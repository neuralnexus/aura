//! Redis/Valkey session-store backend.
//!
//! The A2A task store ([`task_store`]), the HITL approval store
//! ([`approval_store`]), and the event bus ([`event_bus`]) are all
//! Redis-backed, so A2A send/poll/list, conversational approvals, and —
//! through `crate::a2a`'s bus bridge — A2A streaming/subscribe/cancel all
//! work across instances. Each submodule documents its own key schema under
//! the configured `key_prefix`. See `docs/design/session-storage.md`.

mod approval_store;
mod event_bus;
mod investigation_store;
mod task_store;

use std::sync::Arc;

use a2a_server::TaskStore;
use async_trait::async_trait;
use aura::investigation::InvestigationStore;
use aura::session_store::{ApprovalStore, EventBus, SessionStoreError};
use aura_config::{RedisSessionStoreConfig, SessionStoreBackend};
use bytes::Bytes;
use futures_util::StreamExt;
use redis::Client;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};

use super::SessionStore;
use approval_store::RedisApprovalStore;
use event_bus::RedisEventBus;
use investigation_store::RedisInvestigationStore;
use task_store::RedisTaskStore;

pub struct RedisSessionStore {
    conn: ConnectionManager,
    key_prefix: String,
    connect_timeout: std::time::Duration,
    tasks: Arc<RedisTaskStore>,
    approvals: Arc<RedisApprovalStore>,
    bus: Arc<RedisEventBus>,
    investigations: Arc<RedisInvestigationStore>,
}

impl RedisSessionStore {
    /// Connect and eagerly verify reachability (bounded by the configured
    /// connect timeout) so a misconfigured backend fails at startup, not on
    /// the first request.
    pub async fn connect(config: &RedisSessionStoreConfig) -> Result<Self, SessionStoreError> {
        let client =
            Client::open(config.url.as_str()).map_err(|e| SessionStoreError::InvalidUrl {
                reason: e.to_string(),
            })?;

        let timeout = config.connect_timeout;
        let manager_config = ConnectionManagerConfig::new()
            .set_connection_timeout(timeout)
            .set_response_timeout(timeout);
        let conn = tokio::time::timeout(
            timeout,
            ConnectionManager::new_with_config(client.clone(), manager_config),
        )
        .await
        .map_err(|_| SessionStoreError::ConnectTimeout { timeout })?
        .map_err(|e| SessionStoreError::Connect {
            reason: e.to_string(),
        })?;

        let store = Self {
            key_prefix: config.key_prefix.clone(),
            connect_timeout: config.connect_timeout,
            tasks: Arc::new(RedisTaskStore::new(
                conn.clone(),
                &config.key_prefix,
                config.task_ttl_secs,
            )),
            approvals: Arc::new(RedisApprovalStore::new(conn.clone(), &config.key_prefix)),
            bus: Arc::new(RedisEventBus::new(
                client,
                conn.clone(),
                &config.key_prefix,
                timeout,
            )),
            investigations: Arc::new(RedisInvestigationStore::new(
                conn.clone(),
                &config.key_prefix,
                config.investigation_ttl_secs,
            )),
            conn,
        };
        store.verify_capabilities().await?;
        Ok(store)
    }

    async fn verify_capabilities(&self) -> Result<(), SessionStoreError> {
        let mut conn = self.conn.clone();
        let probe = uuid::Uuid::new_v4();
        let hash_key = format!("{}:capability:{probe}:hash", self.key_prefix);
        let zset_key = format!("{}:capability:{probe}:zset", self.key_prefix);
        let string_key = format!("{}:capability:{probe}:string", self.key_prefix);
        let set_key = format!("{}:capability:{probe}:set", self.key_prefix);
        let probe_result: Result<(), String> = async {
            let response: String = redis::cmd("EVAL")
                .arg(
                    r#"
local now = redis.call('TIME')
redis.call('TYPE', KEYS[1])
redis.call('PEXPIREAT', KEYS[1], 1)
redis.call('EXPIRE', KEYS[4], 1)
redis.call('GET', KEYS[3])
redis.call('HGET', KEYS[1], 'missing')
redis.call('HMGET', KEYS[1], 'missing')
redis.call('SMEMBERS', KEYS[4])
redis.call('SREM', KEYS[4], 'missing')
redis.call('ZRANGE', KEYS[2], 0, -1)
redis.call('ZREVRANGE', KEYS[2], 0, -1)
redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', '+inf')
redis.call('ZREM', KEYS[2], 'missing')
redis.call('HSET', KEYS[1], 'field', 'value')
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' or redis.call('HGET', KEYS[1], 'field') ~= 'value' then
  return redis.error_reply('hash probe failed')
end
if redis.call('HINCRBY', KEYS[1], 'counter', 1) ~= 1 then
  return redis.error_reply('hash increment probe failed')
end
redis.call('SADD', KEYS[4], 'member')
local set_members = redis.call('SMEMBERS', KEYS[4])
if #set_members ~= 1 or set_members[1] ~= 'member' then
  return redis.error_reply('set probe failed')
end
if redis.call('SREM', KEYS[4], 'member') ~= 1 then
  return redis.error_reply('set removal probe failed')
end
redis.call('ZADD', KEYS[2], 1, 'member')
local members = redis.call('ZRANGEBYSCORE', KEYS[2], 1, 1)
if #members ~= 1 or members[1] ~= 'member' then
  return redis.error_reply('sorted-set range probe failed')
end
if redis.call('ZREM', KEYS[2], 'member') ~= 1 then
  return redis.error_reply('sorted-set removal probe failed')
end
local expires_at = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000) + 10000
redis.call('PEXPIREAT', KEYS[1], expires_at)
redis.call('PERSIST', KEYS[1])
redis.call('EXPIRE', KEYS[4], 10)
redis.call('SET', KEYS[3], 'value', 'PX', 10000)
if redis.call('GET', KEYS[3]) ~= 'value' then
  return redis.error_reply('string probe failed')
end
if redis.call('GETDEL', KEYS[3]) ~= 'value' then
  return redis.error_reply('GETDEL probe failed')
end
redis.call('DEL', KEYS[1], KEYS[2], KEYS[4])
return 'PONG'
"#,
                )
                .arg(4)
                .arg(&hash_key)
                .arg(&zset_key)
                .arg(&string_key)
                .arg(&set_key)
                .query_async(&mut conn)
                .await
                .map_err(|error| format!("EVAL probe failed: {error}"))?;
            if response != "PONG" {
                return Err(format!("EVAL probe returned '{response}'"));
            }
            let script_sha: String = redis::cmd("SCRIPT")
                .arg("LOAD")
                .arg("return 'PONG'")
                .query_async(&mut conn)
                .await
                .map_err(|error| format!("SCRIPT LOAD probe failed: {error}"))?;
            let response: String = redis::cmd("EVALSHA")
                .arg(script_sha)
                .arg(0)
                .query_async(&mut conn)
                .await
                .map_err(|error| format!("EVALSHA probe failed: {error}"))?;
            if response != "PONG" {
                return Err(format!("EVALSHA probe returned '{response}'"));
            }
            let response: String = redis::cmd("SETEX")
                .arg(&string_key)
                .arg(10)
                .arg("value")
                .query_async(&mut conn)
                .await
                .map_err(|error| format!("SETEX probe failed: {error}"))?;
            if response != "OK" {
                return Err(format!("SETEX probe returned '{response}'"));
            }
            let value: Option<String> = redis::cmd("GET")
                .arg(&string_key)
                .query_async(&mut conn)
                .await
                .map_err(|error| format!("SETEX verification failed: {error}"))?;
            if value.as_deref() != Some("value") {
                return Err("SETEX verification returned an unexpected value".to_string());
            }
            Ok(())
        }
        .await;
        let cleanup_result: redis::RedisResult<usize> = redis::cmd("DEL")
            .arg(&hash_key)
            .arg(&zset_key)
            .arg(&string_key)
            .arg(&set_key)
            .query_async(&mut conn)
            .await;
        if let Err(reason) = probe_result {
            let cleanup = cleanup_result
                .err()
                .map_or_else(String::new, |error| format!("; cleanup failed: {error}"));
            return Err(SessionStoreError::Request {
                reason: format!("capability probe failed: {reason}{cleanup}"),
            });
        }
        cleanup_result.map_err(|error| SessionStoreError::Request {
            reason: format!("capability probe cleanup failed: {error}"),
        })?;

        let topic = format!("capability:{}", uuid::Uuid::new_v4());
        let mut subscription = self.bus.subscribe(&topic).await?;
        self.bus
            .publish(&topic, Bytes::from_static(b"probe"))
            .await?;
        let received = tokio::time::timeout(self.connect_timeout, subscription.next())
            .await
            .map_err(|_| SessionStoreError::Request {
                reason: "event bus capability probe timed out".to_string(),
            })?;
        if received.as_deref() != Some(b"probe") {
            return Err(SessionStoreError::Request {
                reason: "event bus capability probe returned an unexpected payload".to_string(),
            });
        }
        self.bus
            .verify_subscription_lifecycle(&format!("unsubscribe:{probe}"))
            .await?;
        Ok(())
    }
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    fn backend(&self) -> SessionStoreBackend {
        SessionStoreBackend::Redis
    }

    fn approvals(&self) -> Arc<dyn ApprovalStore> {
        self.approvals.clone()
    }

    fn tasks(&self) -> Arc<dyn TaskStore> {
        self.tasks.clone()
    }

    fn bus(&self) -> Arc<dyn EventBus> {
        self.bus.clone()
    }

    fn investigations(&self) -> Arc<dyn InvestigationStore> {
        self.investigations.clone()
    }

    async fn ping(&self) -> Result<(), SessionStoreError> {
        let mut conn = self.conn.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut conn)
            .await
            .map(|_| ())
            .map_err(|e| SessionStoreError::Request {
                reason: format!("ping failed: {e}"),
            })
    }
}

/// Map a redis failure on an established connection to the store error.
fn request_err(e: redis::RedisError) -> SessionStoreError {
    SessionStoreError::Request {
        reason: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secure_redis_urls_are_compiled_in() {
        redis::Client::open("rediss://localhost:6379").unwrap();
    }
}
