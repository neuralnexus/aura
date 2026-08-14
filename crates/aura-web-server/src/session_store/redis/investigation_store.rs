//! Redis-backed investigation projections and replayable timelines.
//!
//! Key schema under the configured prefix:
//!
//! | Key                                      | Type | Purpose |
//! | ---------------------------------------- | ---- | ------- |
//! | `{p}:investigation:{id}`                 | hash | projection and version |
//! | `{p}:investigation:{id}:events`          | zset | sequence-indexed timeline |
//! | `{p}:investigations`                     | zset | creation-time index |
//! | `{p}:investigations:queue`               | zset | oldest-first work queue |
//! | `{p}:investigations:leases`              | zset | lease-expiry recovery index |
//! | `{p}:investigations:retention`           | zset | terminal index expiry |
//! | `{p}:investigation:dedupe:{sha256}`      | str  | idempotency mapping |

use std::num::NonZeroU64;
use std::str::FromStr;

use async_trait::async_trait;
use aura::investigation::{
    InvestigationCreate, InvestigationCreateResult, InvestigationId, InvestigationListQuery,
    InvestigationRecord, InvestigationStatus, InvestigationStore, InvestigationStoreError,
    InvestigationWrite, NewInvestigationEvent, prepare_create, prepare_update,
};
use aura::session_store::SessionStoreError;
use aura_events::investigation::InvestigationEvent;
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Script};

const CREATE_SCRIPT: &str = r#"
local dedupe_kind = redis.call('TYPE', KEYS[5]).ok
if dedupe_kind ~= 'none' and dedupe_kind ~= 'string' then
  return redis.error_reply('investigation dedupe key has wrong Redis type: ' .. dedupe_kind)
end
local existing = redis.call('GET', KEYS[5])
if existing then
  return existing
end
local record_kind = redis.call('TYPE', KEYS[1]).ok
local events_kind = redis.call('TYPE', KEYS[2]).ok
if record_kind ~= 'none' or events_kind ~= 'none' then
  return '__id_collision__'
end
for index, key in ipairs({KEYS[3], KEYS[4], KEYS[6]}) do
  local kind = redis.call('TYPE', key).ok
  if kind ~= 'none' and kind ~= 'zset' then
    return redis.error_reply('investigation index ' .. index .. ' has wrong Redis type: ' .. kind)
  end
end
local now = redis.call('TIME')
local now_ms = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
local expired = redis.call('ZRANGEBYSCORE', KEYS[6], '-inf', now_ms, 'LIMIT', 0, 1000)
redis.call('HSET', KEYS[1],
  'version', 1,
  'status', ARGV[6],
  'terminal', 0,
  'lease_owner', '',
  'lease_token', '',
  'lease_expires_at', 0,
  'cancel_requested', ARGV[9],
  'steering_count', ARGV[10],
  'terminal_expires_at', 0,
  'dedupe_hash', ARGV[7],
  'record', ARGV[1])
redis.call('ZADD', KEYS[2], 1, ARGV[2])
for _, expired_id in ipairs(expired) do
  redis.call('ZREM', KEYS[3], expired_id)
  redis.call('ZREM', KEYS[6], expired_id)
end
redis.call('ZADD', KEYS[3], now_ms, ARGV[3])
redis.call('ZADD', KEYS[4], now_ms, ARGV[3])
redis.call('SET', KEYS[5], ARGV[3] .. '|' .. ARGV[8])
return ARGV[3]
"#;

const FETCH_RECORD_SCRIPT: &str = r#"
local function unreadable(reason)
  return {false, false, reason, false, false, false, false, false, false}
end
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'none' then
  return unreadable('missing')
end
if kind ~= 'hash' then
  return unreadable('wrong Redis type: ' .. kind)
end
local events_kind = redis.call('TYPE', KEYS[2]).ok
if events_kind ~= 'zset' then
  return unreadable('timeline has wrong Redis type: ' .. events_kind)
end
local record = redis.call('HGET', KEYS[1], 'record')
if not record then
  return unreadable('missing record payload')
end
local version_value = redis.call('HGET', KEYS[1], 'version')
local version = tonumber(version_value)
if not version or version < 1 or version ~= math.floor(version) then
  return unreadable('invalid version metadata')
end
local status = redis.call('HGET', KEYS[1], 'status')
local valid_status = status == 'queued'
  or status == 'running'
  or status == 'awaiting_input'
  or status == 'completed'
  or status == 'failed'
  or status == 'cancelled'
  or status == 'interrupted'
if not valid_status then
  return unreadable('invalid status metadata')
end
local terminal = redis.call('HGET', KEYS[1], 'terminal')
if terminal ~= '0' and terminal ~= '1' then
  return unreadable('invalid terminal metadata')
end
local status_is_terminal = status == 'completed'
  or status == 'failed'
  or status == 'cancelled'
  or status == 'interrupted'
if (terminal == '1') ~= status_is_terminal then
  return unreadable('inconsistent terminal metadata')
end
local cancel_requested = redis.call('HGET', KEYS[1], 'cancel_requested')
if cancel_requested ~= '0' and cancel_requested ~= '1' then
  return unreadable('invalid cancellation metadata')
end
local steering_value = redis.call('HGET', KEYS[1], 'steering_count')
local steering_count = tonumber(steering_value)
if not steering_count or steering_count < 0 or steering_count ~= math.floor(steering_count) then
  return unreadable('invalid steering metadata')
end
local terminal_expiry_value = redis.call('HGET', KEYS[1], 'terminal_expires_at')
local terminal_expiry = tonumber(terminal_expiry_value)
if not terminal_expiry or terminal_expiry < 0 or terminal_expiry ~= math.floor(terminal_expiry) then
  return unreadable('invalid terminal expiry metadata')
end
if not status_is_terminal and terminal_expiry ~= 0 then
  return unreadable('inconsistent terminal expiry metadata')
end
local lease_owner = redis.call('HGET', KEYS[1], 'lease_owner')
local lease_token = redis.call('HGET', KEYS[1], 'lease_token')
local lease_expiry_value = redis.call('HGET', KEYS[1], 'lease_expires_at')
local lease_expiry = tonumber(lease_expiry_value)
if not lease_owner or not lease_token or not lease_expiry
    or lease_expiry < 0 or lease_expiry ~= math.floor(lease_expiry) then
  return unreadable('invalid lease metadata')
end
local owner_is_blank = string.match(lease_owner, '^%s*$') ~= nil
local token_is_blank = string.match(lease_token, '^%s*$') ~= nil
if status == 'running' then
  if owner_is_blank or token_is_blank or lease_expiry <= 0 then
    return unreadable('running projection has no valid lease')
  end
elseif lease_owner ~= '' or lease_token ~= '' or lease_expiry ~= 0 then
  return unreadable('non-running projection retains lease metadata')
end
local dedupe_hash = redis.call('HGET', KEYS[1], 'dedupe_hash')
if not dedupe_hash or dedupe_hash == '' then
  return unreadable('missing idempotency metadata')
end
local dedupe_key = ARGV[1] .. dedupe_hash
if redis.call('TYPE', dedupe_key).ok ~= 'string' then
  return unreadable('missing idempotency mapping')
end
local dedupe_mapping = redis.call('GET', dedupe_key)
if not dedupe_mapping or string.sub(dedupe_mapping, 1, string.len(ARGV[2]) + 1) ~= ARGV[2] .. '|' then
  return unreadable('mismatched idempotency mapping')
end
return {
  record,
  lease_expiry_value,
  false,
  version_value,
  status,
  lease_owner,
  lease_token,
  cancel_requested,
  steering_value
}
"#;

const UPDATE_SCRIPT: &str = r#"
local record_kind = redis.call('TYPE', KEYS[1]).ok
if record_kind == 'none' then
  return {-1, 0, 0}
end
if record_kind ~= 'hash' then
  return redis.error_reply('investigation record has wrong Redis type: ' .. record_kind)
end
for index, key in ipairs({KEYS[2], KEYS[3], KEYS[4], KEYS[5]}) do
  local kind = redis.call('TYPE', key).ok
  if kind ~= 'none' and kind ~= 'zset' then
    return redis.error_reply('investigation index ' .. index .. ' has wrong Redis type: ' .. kind)
  end
end
local current = tonumber(redis.call('HGET', KEYS[1], 'version'))
if not current then
  return redis.error_reply('investigation record has an invalid version')
end
if current ~= tonumber(ARGV[1]) then
  return {0, current, 0}
end
local old_status = redis.call('HGET', KEYS[1], 'status')
local now = redis.call('TIME')
local now_ms = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
if ARGV[17] == 'owned' or ARGV[17] == 'active' then
  local old_owner = redis.call('HGET', KEYS[1], 'lease_owner')
  local old_token = redis.call('HGET', KEYS[1], 'lease_token')
  local old_expiry = tonumber(redis.call('HGET', KEYS[1], 'lease_expires_at')) or 0
  if ARGV[15] == '' or ARGV[16] == '' or old_status ~= 'running' or old_owner ~= ARGV[15] or old_token ~= ARGV[16] or old_expiry <= now_ms then
    return {-3, current, old_expiry}
  end
  if ARGV[17] == 'active' then
    if redis.call('HGET', KEYS[1], 'cancel_requested') == '1' then
      return {-5, current, old_expiry}
    end
    local steering_count = tonumber(redis.call('HGET', KEYS[1], 'steering_count')) or 0
    if steering_count > tonumber(ARGV[21]) then
      return {-6, current, old_expiry}
    end
  end
elseif ARGV[17] == 'expired' then
  local old_token = redis.call('HGET', KEYS[1], 'lease_token')
  local old_expiry = tonumber(redis.call('HGET', KEYS[1], 'lease_expires_at')) or 0
  if ARGV[16] == '' or old_status ~= 'running' or old_token ~= ARGV[16] then
    return {-3, current, old_expiry}
  end
  if old_expiry > now_ms then
    return {-4, current, old_expiry}
  end
end
local terminal = redis.call('HGET', KEYS[1], 'terminal')
if terminal == '1' and old_status ~= ARGV[6] then
  return {-2, current, 0}
end
local dedupe_hash = redis.call('HGET', KEYS[1], 'dedupe_hash')
if not dedupe_hash or dedupe_hash == '' then
  return {-7, current, 0}
end
local dedupe_key = ARGV[12] .. dedupe_hash
if redis.call('TYPE', dedupe_key).ok ~= 'string' then
  return {-7, current, 0}
end
local dedupe_mapping = redis.call('GET', dedupe_key)
if not dedupe_mapping or string.sub(dedupe_mapping, 1, string.len(ARGV[9]) + 1) ~= ARGV[9] .. '|' then
  return {-7, current, 0}
end
local new_lease_expiry = tonumber(ARGV[11])
if not new_lease_expiry then
  return redis.error_reply('investigation lease expiry is invalid')
end
if ARGV[13] ~= '' and tonumber(ARGV[18]) >= 0 then
  new_lease_expiry = now_ms + tonumber(ARGV[18])
elseif ARGV[13] ~= '' then
  new_lease_expiry = tonumber(redis.call('HGET', KEYS[1], 'lease_expires_at')) or new_lease_expiry
end
redis.call('HSET', KEYS[1],
  'version', ARGV[2],
  'status', ARGV[6],
  'terminal', ARGV[7],
  'lease_owner', ARGV[13],
  'lease_token', ARGV[14],
  'lease_expires_at', new_lease_expiry,
  'cancel_requested', ARGV[19],
  'steering_count', ARGV[20],
  'record', ARGV[3])
if ARGV[4] ~= '' then
  redis.call('ZADD', KEYS[2], ARGV[5], ARGV[4])
end
if ARGV[6] == 'queued' then
  redis.call('ZADD', KEYS[3], ARGV[8], ARGV[9])
else
  redis.call('ZREM', KEYS[3], ARGV[9])
end
if ARGV[6] == 'running' and new_lease_expiry > 0 then
  redis.call('ZADD', KEYS[4], new_lease_expiry, ARGV[9])
else
  redis.call('ZREM', KEYS[4], ARGV[9])
end
if ARGV[7] == '1' and tonumber(ARGV[10]) > 0 then
  local terminal_expiry = tonumber(redis.call('HGET', KEYS[1], 'terminal_expires_at')) or 0
  if terminal_expiry == 0 then
    terminal_expiry = now_ms + tonumber(ARGV[10]) * 1000
    redis.call('HSET', KEYS[1], 'terminal_expires_at', terminal_expiry)
  end
  redis.call('PEXPIREAT', KEYS[1], terminal_expiry)
  redis.call('PEXPIREAT', KEYS[2], terminal_expiry)
  redis.call('PEXPIREAT', dedupe_key, terminal_expiry)
  redis.call('ZADD', KEYS[5], terminal_expiry, ARGV[9])
else
  redis.call('HSET', KEYS[1], 'terminal_expires_at', 0)
  redis.call('PERSIST', KEYS[1])
  redis.call('PERSIST', KEYS[2])
  redis.call('PERSIST', dedupe_key)
  redis.call('ZREM', KEYS[5], ARGV[9])
end
return {1, tonumber(ARGV[2]), new_lease_expiry}
"#;

const RENEW_LEASE_SCRIPT: &str = r#"
local record_kind = redis.call('TYPE', KEYS[1]).ok
if record_kind == 'none' then
  return -1
end
if record_kind ~= 'hash' then
  return redis.error_reply('investigation record has wrong Redis type: ' .. record_kind)
end
local leases_kind = redis.call('TYPE', KEYS[2]).ok
if leases_kind ~= 'none' and leases_kind ~= 'zset' then
  return redis.error_reply('investigation lease index has wrong Redis type: ' .. leases_kind)
end
local duration_ms = tonumber(ARGV[4])
if not duration_ms or duration_ms <= 0 or duration_ms ~= math.floor(duration_ms) then
  return redis.error_reply('investigation lease duration is invalid')
end
local expiry = tonumber(redis.call('HGET', KEYS[1], 'lease_expires_at'))
if not expiry then
  return redis.error_reply('investigation lease expiry is invalid')
end
local now = redis.call('TIME')
local now_ms = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
local status = redis.call('HGET', KEYS[1], 'status')
local owner = redis.call('HGET', KEYS[1], 'lease_owner')
local token = redis.call('HGET', KEYS[1], 'lease_token')
if ARGV[2] == '' or ARGV[3] == '' or status ~= 'running'
    or owner ~= ARGV[2] or token ~= ARGV[3] or expiry <= now_ms then
  return 0
end
local new_expiry = now_ms + duration_ms
redis.call('HSET', KEYS[1], 'lease_expires_at', new_expiry)
redis.call('ZADD', KEYS[2], new_expiry, ARGV[1])
return new_expiry
"#;

const CHECK_ACTIVE_SCRIPT: &str = r#"
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'none' then
  return -1
end
if kind ~= 'hash' then
  return redis.error_reply('investigation record has wrong Redis type: ' .. kind)
end
if redis.call('HGET', KEYS[1], 'cancel_requested') == '1' then
  return -2
end
local steering_count = tonumber(redis.call('HGET', KEYS[1], 'steering_count')) or 0
if steering_count > tonumber(ARGV[3]) then
  return -3
end
local status = redis.call('HGET', KEYS[1], 'status')
local owner = redis.call('HGET', KEYS[1], 'lease_owner')
local token = redis.call('HGET', KEYS[1], 'lease_token')
local expiry = tonumber(redis.call('HGET', KEYS[1], 'lease_expires_at')) or 0
local now = redis.call('TIME')
local now_ms = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
if ARGV[1] == '' or ARGV[2] == '' or status ~= 'running' or owner ~= ARGV[1] or token ~= ARGV[2] or expiry <= now_ms then
  return 0
end
return 1
"#;

pub struct RedisInvestigationStore {
    conn: ConnectionManager,
    key_prefix: String,
    ttl_secs: Option<NonZeroU64>,
    create_script: Script,
    update_script: Script,
    renew_lease_script: Script,
    check_active_script: Script,
}

enum UpdateFence<'a> {
    Owned {
        owner: &'a str,
        token: &'a str,
    },
    Active {
        owner: &'a str,
        token: &'a str,
        applied_steering: usize,
    },
    Expired {
        token: &'a str,
    },
}

impl RedisInvestigationStore {
    pub fn new(conn: ConnectionManager, key_prefix: &str, ttl_secs: Option<NonZeroU64>) -> Self {
        Self {
            conn,
            key_prefix: key_prefix.to_string(),
            ttl_secs,
            create_script: Script::new(CREATE_SCRIPT),
            update_script: Script::new(UPDATE_SCRIPT),
            renew_lease_script: Script::new(RENEW_LEASE_SCRIPT),
            check_active_script: Script::new(CHECK_ACTIVE_SCRIPT),
        }
    }

    fn record_key(&self, id: &InvestigationId) -> String {
        format!("{}:investigation:{id}", self.key_prefix)
    }

    fn events_key(&self, id: &InvestigationId) -> String {
        format!("{}:investigation:{id}:events", self.key_prefix)
    }

    fn index_key(&self) -> String {
        format!("{}:investigations", self.key_prefix)
    }

    fn queue_key(&self) -> String {
        format!("{}:investigations:queue", self.key_prefix)
    }

    fn leases_key(&self) -> String {
        format!("{}:investigations:leases", self.key_prefix)
    }

    fn retention_key(&self) -> String {
        format!("{}:investigations:retention", self.key_prefix)
    }

    fn dedupe_key_prefix(&self) -> String {
        format!("{}:investigation:dedupe:", self.key_prefix)
    }

    fn dedupe_key(&self, hash: &str) -> String {
        format!("{}:investigation:dedupe:{hash}", self.key_prefix)
    }

    fn ttl(&self) -> u64 {
        self.ttl_secs.map_or(0, NonZeroU64::get)
    }

    async fn get_required(
        &self,
        id: &InvestigationId,
    ) -> Result<InvestigationRecord, InvestigationStoreError> {
        self.get(id)
            .await?
            .ok_or(InvestigationStoreError::NotFound(*id))
    }

    async fn fetch_records(
        &self,
        ids: &[String],
        tolerate_decode_errors: bool,
    ) -> Result<(Vec<InvestigationRecord>, Vec<String>, Vec<String>), InvestigationStoreError> {
        if ids.is_empty() {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        }
        let mut conn = self.conn.clone();
        let mut pipe = redis::pipe();
        let mut valid_ids = Vec::with_capacity(ids.len());
        let mut stale = Vec::new();
        for id in ids {
            match InvestigationId::from_str(id) {
                Ok(parsed) if parsed.to_string() == *id => {
                    pipe.cmd("EVAL")
                        .arg(FETCH_RECORD_SCRIPT)
                        .arg(2)
                        .arg(self.record_key(&parsed))
                        .arg(self.events_key(&parsed))
                        .arg(self.dedupe_key_prefix())
                        .arg(parsed.to_string());
                    valid_ids.push((id.clone(), parsed));
                }
                Ok(_) => {
                    tracing::warn!(investigation_id = %id, "non-canonical investigation index entry skipped");
                    stale.push(id.clone());
                }
                Err(error) => {
                    tracing::warn!(%error, investigation_id = %id, "invalid investigation index entry skipped");
                    stale.push(id.clone());
                }
            }
        }
        if valid_ids.is_empty() {
            return Ok((Vec::new(), stale, Vec::new()));
        }
        let payloads: Vec<Vec<Option<Vec<u8>>>> = pipe
            .query_async(&mut conn)
            .await
            .map_err(super::request_err)?;

        let mut records = Vec::with_capacity(ids.len());
        let mut corrupt = Vec::new();
        for ((id, expected_id), fields) in valid_ids.iter().zip(payloads) {
            let fields = match decode_fetch_fields(fields, id) {
                Ok(fields) => fields,
                Err(error) if tolerate_decode_errors => {
                    tracing::error!(%error, investigation_id = %id, "binary-corrupt investigation index entry skipped");
                    corrupt.push(id.clone());
                    continue;
                }
                Err(error) => return Err(error),
            };
            let [
                payload,
                lease_expiry,
                issue,
                version,
                status,
                lease_owner,
                lease_token,
                cancel_requested,
                steering_count,
            ] = fields.as_slice()
            else {
                return Err(InvestigationStoreError::Backend(
                    SessionStoreError::Decode {
                        reason: format!(
                            "investigation {id} fetch returned {} fields instead of 9",
                            fields.len()
                        ),
                    },
                ));
            };
            if issue.as_deref() == Some("missing") {
                stale.push(id.clone());
                continue;
            }
            let decoded = issue.as_deref().map_or_else(
                || {
                    let lease_expiry = required_metadata(lease_expiry, id, "lease expiry")?
                        .parse::<i64>()
                        .map_err(|error| metadata_error(id, "lease expiry", error))?;
                    let version = required_metadata(version, id, "version")?
                        .parse::<u64>()
                        .map_err(|error| metadata_error(id, "version", error))?;
                    let status = required_metadata(status, id, "status")?;
                    let lease_owner = required_metadata(lease_owner, id, "lease owner")?;
                    let lease_token = required_metadata(lease_token, id, "lease token")?;
                    let cancel_requested = match required_metadata(
                        cancel_requested,
                        id,
                        "cancellation",
                    )? {
                        "0" => false,
                        "1" => true,
                        value => {
                            return Err(InvestigationStoreError::Backend(
                                SessionStoreError::Decode {
                                    reason: format!(
                                        "investigation {id} has invalid cancellation metadata '{value}'"
                                    ),
                                },
                            ));
                        }
                    };
                    let steering_count = required_metadata(
                        steering_count,
                        id,
                        "steering count",
                    )?
                    .parse::<usize>()
                    .map_err(|error| metadata_error(id, "steering count", error))?;
                    let payload = payload.as_deref().ok_or_else(|| {
                        InvestigationStoreError::Backend(SessionStoreError::Decode {
                            reason: format!("investigation {id} record payload is missing"),
                        })
                    })?;
                    parse_record(
                        payload,
                        expected_id,
                        RecordMetadata {
                            version,
                            status,
                            lease_owner,
                            lease_token,
                            lease_expiry,
                            cancel_requested,
                            steering_count,
                        },
                    )
                },
                |issue| {
                    Err(InvestigationStoreError::Backend(
                        SessionStoreError::Decode {
                            reason: format!("investigation {id} record is unreadable: {issue}"),
                        },
                    ))
                },
            );
            match decoded {
                Ok(record) => records.push(record),
                Err(error) if tolerate_decode_errors => {
                    tracing::error!(%error, investigation_id = %id, "corrupt investigation index entry skipped");
                    corrupt.push(id.clone());
                }
                Err(error) => return Err(error),
            }
        }
        Ok((records, stale, corrupt))
    }

    async fn prune_stale(&self, ids: &[String]) -> Result<(), InvestigationStoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.clone();
        redis::pipe()
            .zrem(self.index_key(), ids)
            .zrem(self.queue_key(), ids)
            .zrem(self.leases_key(), ids)
            .zrem(self.retention_key(), ids)
            .query_async::<()>(&mut conn)
            .await
            .map_err(super::request_err)?;
        Ok(())
    }

    async fn prune_operational(&self, ids: &[String]) -> Result<(), InvestigationStoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.clone();
        redis::pipe()
            .zrem(self.queue_key(), ids)
            .zrem(self.leases_key(), ids)
            .query_async::<()>(&mut conn)
            .await
            .map_err(super::request_err)?;
        Ok(())
    }

    async fn prune_leases(&self, ids: &[String]) -> Result<(), InvestigationStoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.clone();
        conn.zrem::<_, _, usize>(self.leases_key(), ids)
            .await
            .map_err(super::request_err)?;
        Ok(())
    }

    async fn prune_expired_retention(&self) -> Result<(), InvestigationStoreError> {
        let mut conn = self.conn.clone();
        let (seconds, microseconds): (i64, i64) = redis::cmd("TIME")
            .query_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        let now_ms = seconds * 1_000 + microseconds / 1_000;
        let ids: Vec<String> = redis::cmd("ZRANGEBYSCORE")
            .arg(self.retention_key())
            .arg("-inf")
            .arg(now_ms)
            .arg("LIMIT")
            .arg(0)
            .arg(1000)
            .query_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        if !ids.is_empty() {
            redis::pipe()
                .zrem(self.index_key(), &ids)
                .zrem(self.retention_key(), &ids)
                .query_async::<()>(&mut conn)
                .await
                .map_err(super::request_err)?;
        }
        Ok(())
    }

    async fn update_inner(
        &self,
        expected_version: u64,
        fence: Option<UpdateFence<'_>>,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        if record.version != expected_version {
            return Err(InvestigationStoreError::InvalidUpdate(format!(
                "record version {} does not match expected version {expected_version}",
                record.version
            )));
        }
        let previous = self.get_required(&record.id).await?;
        if previous.version != expected_version {
            return Err(InvestigationStoreError::Conflict {
                expected: expected_version,
                current: previous.version,
            });
        }
        let write = prepare_update(&previous, record, event)?;
        let record_json = serde_json::to_string(&write.record).map_err(encode_err)?;
        let event_json = write
            .event
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(encode_err)?
            .unwrap_or_default();
        let status = write.record.status.to_string();
        let terminal = i32::from(write.record.status.is_terminal());
        let ttl = self.ttl();
        let (lease_owner, lease_token, lease_expiry) =
            write.record.lease.as_ref().map_or(("", "", 0), |lease| {
                (
                    lease.owner.as_str(),
                    lease.token.as_str(),
                    lease.expires_at.timestamp_millis(),
                )
            });
        let lease_duration_ms = match (previous.lease.as_ref(), write.record.lease.as_ref()) {
            (Some(previous), Some(next))
                if previous.owner == next.owner && previous.token == next.token =>
            {
                -1
            }
            (_, Some(lease)) => (lease.expires_at - chrono::Utc::now())
                .num_milliseconds()
                .max(0),
            (_, None) => 0,
        };
        let (fence_owner, fence_token, fence_mode, applied_steering) = match fence {
            Some(UpdateFence::Owned { owner, token }) => (owner, token, "owned", 0),
            Some(UpdateFence::Active {
                owner,
                token,
                applied_steering,
            }) => (owner, token, "active", applied_steering),
            Some(UpdateFence::Expired { token }) => ("", token, "expired", 0),
            None => ("", "", "", 0),
        };
        let mut conn = self.conn.clone();
        let result: (i64, u64, i64) = self
            .update_script
            .key(self.record_key(&write.record.id))
            .key(self.events_key(&write.record.id))
            .key(self.queue_key())
            .key(self.leases_key())
            .key(self.retention_key())
            .arg(expected_version)
            .arg(write.record.version)
            .arg(record_json)
            .arg(event_json)
            .arg(write.record.last_event_sequence)
            .arg(status)
            .arg(terminal)
            .arg(write.record.created_at.timestamp_millis())
            .arg(write.record.id.to_string())
            .arg(ttl)
            .arg(lease_expiry)
            .arg(self.dedupe_key_prefix())
            .arg(lease_owner)
            .arg(lease_token)
            .arg(fence_owner)
            .arg(fence_token)
            .arg(fence_mode)
            .arg(lease_duration_ms)
            .arg(i32::from(write.record.cancel_requested))
            .arg(write.record.steering.len())
            .arg(applied_steering)
            .invoke_async(&mut conn)
            .await
            .map_err(super::request_err)?;

        match result {
            (1, _, lease_expiry) => {
                let mut record = write.record;
                apply_lease_expiry(&mut record, Some(lease_expiry))?;
                Ok(InvestigationWrite {
                    record,
                    event: write.event,
                })
            }
            (-1, _, _) => Err(InvestigationStoreError::NotFound(write.record.id)),
            (-2, _, _) => Err(InvestigationStoreError::InvalidUpdate(
                "terminal investigation status cannot change".to_string(),
            )),
            (-3, _, _) => Err(InvestigationStoreError::LeaseLost),
            (-4, _, _) => Err(InvestigationStoreError::LeaseNotExpired),
            (-5, _, _) => Err(InvestigationStoreError::ExecutionCancelled),
            (-6, _, _) => Err(InvestigationStoreError::ExecutionSuperseded),
            (-7, _, _) => Err(InvestigationStoreError::Backend(
                SessionStoreError::Decode {
                    reason: format!(
                        "investigation {} has invalid idempotency metadata",
                        write.record.id
                    ),
                },
            )),
            (0, current, _) => Err(InvestigationStoreError::Conflict {
                expected: expected_version,
                current,
            }),
            (code, current, _) => Err(InvestigationStoreError::Backend(
                SessionStoreError::Request {
                    reason: format!("unexpected investigation update result {code}/{current}"),
                },
            )),
        }
    }
}

#[async_trait]
impl InvestigationStore for RedisInvestigationStore {
    async fn create(
        &self,
        create: InvestigationCreate,
    ) -> Result<InvestigationCreateResult, InvestigationStoreError> {
        let dedupe_hash = create.idempotency_hash.clone();
        let request_fingerprint = create.request_fingerprint.clone();
        let (record, event) = prepare_create(create)?;
        let record_json = serde_json::to_string(&record).map_err(encode_err)?;
        let event_json = serde_json::to_string(&event).map_err(encode_err)?;
        let id = record.id.to_string();
        let mut conn = self.conn.clone();
        let resolved_id: String = self
            .create_script
            .key(self.record_key(&record.id))
            .key(self.events_key(&record.id))
            .key(self.index_key())
            .key(self.queue_key())
            .key(self.dedupe_key(&dedupe_hash))
            .key(self.retention_key())
            .arg(record_json)
            .arg(event_json)
            .arg(&id)
            .arg(record.created_at.timestamp_millis())
            .arg(self.ttl())
            .arg(record.status.to_string())
            .arg(&dedupe_hash)
            .arg(&request_fingerprint)
            .arg(i32::from(record.cancel_requested))
            .arg(record.steering.len())
            .invoke_async(&mut conn)
            .await
            .map_err(super::request_err)?;

        if resolved_id == "__id_collision__" {
            return Err(InvestigationStoreError::Backend(
                SessionStoreError::Request {
                    reason: format!("generated investigation id {id} already exists"),
                },
            ));
        }
        if resolved_id == id {
            return Ok(InvestigationCreateResult {
                record,
                event,
                created: true,
            });
        }

        let (existing_id, existing_fingerprint) = resolved_id.split_once('|').ok_or_else(|| {
            InvestigationStoreError::Backend(SessionStoreError::Decode {
                reason: "invalid investigation idempotency mapping".to_string(),
            })
        })?;
        if existing_fingerprint != request_fingerprint {
            return Err(InvestigationStoreError::IdempotencyConflict);
        }
        let existing_id = InvestigationId::from_str(existing_id).map_err(|e| {
            InvestigationStoreError::Backend(SessionStoreError::Decode {
                reason: format!("invalid idempotency mapping '{resolved_id}': {e}"),
            })
        })?;
        let existing = self.get_required(&existing_id).await?;
        let creation_event = self
            .events_after(&existing_id, 0, 1)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                InvestigationStoreError::Backend(SessionStoreError::Decode {
                    reason: format!("investigation {existing_id} has no creation event"),
                })
            })?;
        Ok(InvestigationCreateResult {
            record: existing,
            event: creation_event,
            created: false,
        })
    }

    async fn get(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationRecord>, InvestigationStoreError> {
        let id = id.to_string();
        let (mut records, stale, corrupt) =
            self.fetch_records(std::slice::from_ref(&id), false).await?;
        debug_assert!(corrupt.is_empty());
        if stale.is_empty() {
            Ok(records.pop())
        } else {
            Ok(None)
        }
    }

    async fn list(
        &self,
        query: &InvestigationListQuery,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        self.prune_expired_retention().await?;
        let limit = query.limit.clamp(1, 500);
        let mut position = 0_isize;
        let mut matched = 0_usize;
        let mut scanned = 0_usize;
        let mut output = Vec::with_capacity(limit);
        const BATCH: isize = 200;
        const MAX_SCAN: usize = 1_000;
        loop {
            if scanned >= MAX_SCAN {
                return Err(InvestigationStoreError::QueryScanLimit);
            }
            let mut conn = self.conn.clone();
            let ids: Vec<String> = if query.oldest_first {
                conn.zrange(self.index_key(), position, position + BATCH - 1)
                    .await
                    .map_err(super::request_err)?
            } else {
                conn.zrevrange(self.index_key(), position, position + BATCH - 1)
                    .await
                    .map_err(super::request_err)?
            };
            if ids.is_empty() {
                break;
            }
            let batch_len = ids.len();
            scanned += batch_len;
            let (records, stale, corrupt) = self.fetch_records(&ids, true).await?;
            position += (batch_len - stale.len() - corrupt.len()) as isize;
            let mut quarantined = stale;
            quarantined.extend(corrupt);
            self.prune_stale(&quarantined).await?;
            for record in records
                .into_iter()
                .filter(|record| matches_query(record, query))
            {
                if matched < query.offset {
                    matched += 1;
                    continue;
                }
                output.push(record);
                if output.len() == limit {
                    return Ok(output);
                }
            }
            if batch_len < BATCH as usize {
                break;
            }
        }
        Ok(output)
    }

    async fn queued(
        &self,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        let requested = limit.clamp(1, 100);
        let mut position = 0_isize;
        let mut output = Vec::with_capacity(requested);
        loop {
            let mut conn = self.conn.clone();
            let ids: Vec<String> = conn
                .zrange(self.queue_key(), position, position + 99)
                .await
                .map_err(super::request_err)?;
            if ids.is_empty() {
                break;
            }
            let batch_len = ids.len();
            let (records, stale, corrupt) = self.fetch_records(&ids, true).await?;
            position += (batch_len - stale.len() - corrupt.len()) as isize;
            self.prune_stale(&stale).await?;
            self.prune_operational(&corrupt).await?;
            output.extend(
                records
                    .into_iter()
                    .filter(|record| record.status == InvestigationStatus::Queued)
                    .take(requested - output.len()),
            );
            if output.len() == requested || batch_len < 100 {
                break;
            }
        }
        Ok(output)
    }

    async fn expired_leases(
        &self,
        _before: chrono::DateTime<chrono::Utc>,
        limit: usize,
    ) -> Result<Vec<InvestigationRecord>, InvestigationStoreError> {
        const BATCH: usize = 500;
        let requested = limit.clamp(1, 500);
        let mut conn = self.conn.clone();
        let (seconds, microseconds): (i64, i64) = redis::cmd("TIME")
            .query_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        let now_ms = seconds * 1_000 + microseconds / 1_000;
        let mut position = 0_usize;
        let mut output = Vec::with_capacity(requested);
        loop {
            let mut conn = self.conn.clone();
            let ids: Vec<String> = redis::cmd("ZRANGEBYSCORE")
                .arg(self.leases_key())
                .arg("-inf")
                .arg(now_ms)
                .arg("LIMIT")
                .arg(position)
                .arg(BATCH)
                .query_async(&mut conn)
                .await
                .map_err(super::request_err)?;
            if ids.is_empty() {
                break;
            }
            let batch_len = ids.len();
            let (records, stale, corrupt) = self.fetch_records(&ids, true).await?;
            self.prune_stale(&stale).await?;
            self.prune_operational(&corrupt).await?;

            let mut non_running = Vec::new();
            let mut running = Vec::new();
            for record in records {
                if record.status == InvestigationStatus::Running {
                    running.push(record);
                } else {
                    non_running.push(record.id.to_string());
                }
            }
            self.prune_leases(&non_running).await?;
            position += running.len();
            output.extend(running.into_iter().take(requested - output.len()));
            if output.len() == requested || batch_len < BATCH {
                break;
            }
        }
        Ok(output)
    }

    async fn renew_lease(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        lease_duration: std::time::Duration,
    ) -> Result<(), InvestigationStoreError> {
        let duration_ms = i64::try_from(lease_duration.as_millis()).map_err(|_| {
            InvestigationStoreError::InvalidUpdate("lease duration is too large".to_string())
        })?;
        if duration_ms == 0 {
            return Err(InvestigationStoreError::InvalidUpdate(
                "lease duration must be greater than zero".to_string(),
            ));
        }
        let mut conn = self.conn.clone();
        let result: i64 = self
            .renew_lease_script
            .key(self.record_key(id))
            .key(self.leases_key())
            .arg(id.to_string())
            .arg(lease_owner)
            .arg(lease_token)
            .arg(duration_ms)
            .invoke_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        match result {
            -1 => Err(InvestigationStoreError::NotFound(*id)),
            0 => Err(InvestigationStoreError::LeaseLost),
            expiry if expiry > 0 => Ok(()),
            code => Err(InvestigationStoreError::Backend(
                SessionStoreError::Request {
                    reason: format!("unexpected investigation lease-renewal result {code}"),
                },
            )),
        }
    }

    async fn update(
        &self,
        expected_version: u64,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(expected_version, None, record, event)
            .await
    }

    async fn update_owned(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some(UpdateFence::Owned {
                owner: lease_owner,
                token: lease_token,
            }),
            record,
            event,
        )
        .await
    }

    async fn update_active(
        &self,
        expected_version: u64,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some(UpdateFence::Active {
                owner: lease_owner,
                token: lease_token,
                applied_steering,
            }),
            record,
            event,
        )
        .await
    }

    async fn update_expired(
        &self,
        expected_version: u64,
        lease_token: &str,
        record: InvestigationRecord,
        event: Option<NewInvestigationEvent>,
    ) -> Result<InvestigationWrite, InvestigationStoreError> {
        self.update_inner(
            expected_version,
            Some(UpdateFence::Expired { token: lease_token }),
            record,
            event,
        )
        .await
    }

    async fn check_active(
        &self,
        id: &InvestigationId,
        lease_owner: &str,
        lease_token: &str,
        applied_steering: usize,
    ) -> Result<(), InvestigationStoreError> {
        let mut conn = self.conn.clone();
        let result: i64 = self
            .check_active_script
            .key(self.record_key(id))
            .arg(lease_owner)
            .arg(lease_token)
            .arg(applied_steering)
            .invoke_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        match result {
            1 => Ok(()),
            0 => Err(InvestigationStoreError::LeaseLost),
            -1 => Err(InvestigationStoreError::NotFound(*id)),
            -2 => Err(InvestigationStoreError::ExecutionCancelled),
            -3 => Err(InvestigationStoreError::ExecutionSuperseded),
            code => Err(InvestigationStoreError::Backend(
                SessionStoreError::Request {
                    reason: format!("unexpected investigation active-check result {code}"),
                },
            )),
        }
    }

    async fn events_after(
        &self,
        id: &InvestigationId,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<InvestigationEvent>, InvestigationStoreError> {
        if self.get(id).await?.is_none() {
            return Err(InvestigationStoreError::NotFound(*id));
        }
        let mut conn = self.conn.clone();
        let payloads: Vec<String> = redis::cmd("ZRANGEBYSCORE")
            .arg(self.events_key(id))
            .arg(format!("({sequence}"))
            .arg("+inf")
            .arg("LIMIT")
            .arg(0)
            .arg(limit.clamp(1, 1000))
            .query_async(&mut conn)
            .await
            .map_err(super::request_err)?;
        payloads
            .into_iter()
            .map(|json| {
                serde_json::from_str(&json).map_err(|e| {
                    InvestigationStoreError::Backend(SessionStoreError::Decode {
                        reason: format!("investigation event failed to decode: {e}"),
                    })
                })
            })
            .collect()
    }
}

struct RecordMetadata<'a> {
    version: u64,
    status: &'a str,
    lease_owner: &'a str,
    lease_token: &'a str,
    lease_expiry: i64,
    cancel_requested: bool,
    steering_count: usize,
}

fn parse_record(
    json: &str,
    expected_id: &InvestigationId,
    metadata: RecordMetadata<'_>,
) -> Result<InvestigationRecord, InvestigationStoreError> {
    let mut record: InvestigationRecord = serde_json::from_str(json).map_err(|e| {
        InvestigationStoreError::Backend(SessionStoreError::Decode {
            reason: format!("investigation record failed to decode: {e}"),
        })
    })?;
    if record.id != *expected_id {
        return Err(InvestigationStoreError::Backend(
            SessionStoreError::Decode {
                reason: format!(
                    "investigation record id {} does not match requested id {}",
                    record.id, expected_id
                ),
            },
        ));
    }
    if record.version != metadata.version {
        return Err(projection_error(
            expected_id,
            format!(
                "JSON version {} does not match metadata version {}",
                record.version, metadata.version
            ),
        ));
    }
    if record.status.to_string() != metadata.status {
        return Err(projection_error(
            expected_id,
            format!(
                "JSON status {} does not match metadata status {}",
                record.status, metadata.status
            ),
        ));
    }
    if record.cancel_requested != metadata.cancel_requested {
        return Err(projection_error(
            expected_id,
            "JSON cancellation state does not match metadata".to_string(),
        ));
    }
    if record.steering.len() != metadata.steering_count {
        return Err(projection_error(
            expected_id,
            format!(
                "JSON steering count {} does not match metadata count {}",
                record.steering.len(),
                metadata.steering_count
            ),
        ));
    }
    if record.status == InvestigationStatus::Running {
        let lease = record.lease.as_ref().ok_or_else(|| {
            projection_error(
                expected_id,
                "running JSON projection has no lease".to_string(),
            )
        })?;
        if lease.owner != metadata.lease_owner || lease.token != metadata.lease_token {
            return Err(projection_error(
                expected_id,
                "JSON lease ownership does not match metadata".to_string(),
            ));
        }
        apply_lease_expiry(&mut record, Some(metadata.lease_expiry))?;
    } else if record.lease.is_some() {
        return Err(projection_error(
            expected_id,
            "non-running JSON projection retains a lease".to_string(),
        ));
    }
    Ok(record)
}

fn required_metadata<'a>(
    value: &'a Option<String>,
    id: &str,
    field: &str,
) -> Result<&'a str, InvestigationStoreError> {
    value.as_deref().ok_or_else(|| {
        InvestigationStoreError::Backend(SessionStoreError::Decode {
            reason: format!("investigation {id} is missing {field} metadata"),
        })
    })
}

fn decode_fetch_fields(
    fields: Vec<Option<Vec<u8>>>,
    id: &str,
) -> Result<Vec<Option<String>>, InvestigationStoreError> {
    fields
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            value.map(String::from_utf8).transpose().map_err(|error| {
                InvestigationStoreError::Backend(SessionStoreError::Decode {
                    reason: format!(
                        "investigation {id} fetch field {index} contains invalid UTF-8: {error}"
                    ),
                })
            })
        })
        .collect()
}

fn metadata_error(id: &str, field: &str, error: impl std::fmt::Display) -> InvestigationStoreError {
    InvestigationStoreError::Backend(SessionStoreError::Decode {
        reason: format!("investigation {id} has invalid {field} metadata: {error}"),
    })
}

fn projection_error(id: &InvestigationId, reason: String) -> InvestigationStoreError {
    InvestigationStoreError::Backend(SessionStoreError::Decode {
        reason: format!("investigation {id} projection is inconsistent: {reason}"),
    })
}

fn apply_lease_expiry(
    record: &mut InvestigationRecord,
    lease_expiry: Option<i64>,
) -> Result<(), InvestigationStoreError> {
    if let Some(lease) = record.lease.as_mut()
        && let Some(lease_expiry) = lease_expiry.filter(|expiry| *expiry > 0)
    {
        lease.expires_at =
            chrono::DateTime::from_timestamp_millis(lease_expiry).ok_or_else(|| {
                InvestigationStoreError::Backend(SessionStoreError::Decode {
                    reason: format!("invalid investigation lease timestamp {lease_expiry}"),
                })
            })?;
    }
    Ok(())
}

fn encode_err(error: serde_json::Error) -> InvestigationStoreError {
    InvestigationStoreError::Backend(SessionStoreError::Request {
        reason: format!("investigation record failed to encode: {error}"),
    })
}

fn matches_query(record: &InvestigationRecord, query: &InvestigationListQuery) -> bool {
    query.status.is_none_or(|status| record.status == status)
        && query
            .source
            .as_deref()
            .is_none_or(|source| record.alert.source == source)
        && query
            .agent_id
            .as_deref()
            .is_none_or(|agent_id| record.agent_id == agent_id)
        && query
            .team
            .as_deref()
            .is_none_or(|team| record.team.as_deref() == Some(team))
}
