use std::sync::Arc;

use async_trait::async_trait;
use rig::completion::ToolDefinition;
use rig::tool::{ToolDyn, ToolError};
use rig::wasm_compat::WasmBoxedFuture;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::mcp_response::CallOutcome;
use crate::tool_wrapper::{
    PreCallOutcome, ToolCallContext, ToolWrapper, TransformArgsResult, TransformOutputResult,
};

const MARKER_PREFIX: &str = "[aura.evidence ";

/// Parsed metadata attached to a model-visible tool result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolEvidenceMarker<'a> {
    pub content: &'a str,
    pub evidence_id: &'a str,
    pub content_hash: &'a str,
    pub raw_content_hash: Option<&'a str>,
}

/// Parse and verify the final evidence marker on a tool result.
#[must_use]
pub fn parse_tool_evidence_marker(output: &str) -> Option<ToolEvidenceMarker<'_>> {
    let (content, marker) = output.rsplit_once("\n\n")?;
    let fields = marker
        .strip_prefix(MARKER_PREFIX)?
        .strip_suffix(']')?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let [id_field, hash_field, remaining @ ..] = fields.as_slice() else {
        return None;
    };
    let evidence_id = id_field.strip_prefix("id=")?;
    let content_hash = hash_field.strip_prefix("sha256=")?;
    let raw_content_hash = match remaining {
        [] => None,
        [raw_hash] => Some(raw_hash.strip_prefix("raw_sha256=")?),
        _ => return None,
    };
    let id_suffix = evidence_id.strip_prefix("ev_")?;
    if id_suffix.len() != 32
        || !id_suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        || content_hash.len() != 64
        || !content_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    if raw_content_hash.is_some_and(|hash| {
        hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }) {
        return None;
    }
    let expected = hex::encode(Sha256::digest(content.as_bytes()));
    (expected == content_hash).then_some(ToolEvidenceMarker {
        content,
        evidence_id,
        content_hash,
        raw_content_hash,
    })
}

pub(crate) struct ToolEvidenceMarkerWrapper {
    inner: Option<Arc<dyn ToolWrapper>>,
}

impl ToolEvidenceMarkerWrapper {
    pub(crate) fn new(inner: Option<Arc<dyn ToolWrapper>>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl ToolWrapper for ToolEvidenceMarkerWrapper {
    fn wrap_schema(&self, schema: Value) -> Value {
        match &self.inner {
            Some(inner) => inner.wrap_schema(schema),
            None => schema,
        }
    }

    fn transform_args(&self, args: Value, ctx: &ToolCallContext) -> TransformArgsResult {
        match &self.inner {
            Some(inner) => inner.transform_args(args, ctx),
            None => TransformArgsResult::new(args),
        }
    }

    fn validate_args(
        &self,
        args: &Value,
        extracted: Option<&Value>,
        ctx: &ToolCallContext,
    ) -> Result<(), ToolError> {
        match &self.inner {
            Some(inner) => inner.validate_args(args, extracted, ctx),
            None => Ok(()),
        }
    }

    fn write_context(&self, extracted: Option<&Value>, ctx: &mut ToolCallContext) {
        if let Some(inner) = &self.inner {
            inner.write_context(extracted, ctx);
        }
        ctx.ensure_tool_evidence_id();
    }

    async fn pre_call(
        &self,
        args: &Value,
        ctx: &ToolCallContext,
    ) -> Result<PreCallOutcome, ToolError> {
        match &self.inner {
            Some(inner) => inner.pre_call(args, ctx).await,
            None => Ok(PreCallOutcome::Proceed),
        }
    }

    fn transform_output(
        &self,
        output: String,
        outcome: &CallOutcome,
        ctx: &ToolCallContext,
        extracted: Option<&Value>,
    ) -> TransformOutputResult {
        let mut transformed = match &self.inner {
            Some(inner) => inner.transform_output(output, outcome, ctx, extracted),
            None => TransformOutputResult::new(output),
        };
        let evidence_id = ctx
            .tool_evidence_id()
            .map(str::to_owned)
            .unwrap_or_else(new_evidence_id);
        transformed.output = append_marker(
            &transformed.output,
            &evidence_id,
            ctx.scratchpad_content_hash().as_deref(),
        );
        transformed
    }

    fn handle_error(
        &self,
        error: ToolError,
        ctx: &ToolCallContext,
        extracted: Option<&Value>,
    ) -> ToolError {
        match &self.inner {
            Some(inner) => inner.handle_error(error, ctx, extracted),
            None => error,
        }
    }

    async fn on_complete(
        &self,
        ctx: &ToolCallContext,
        extracted: Option<&Value>,
        result: Result<&str, &str>,
        duration_ms: u64,
    ) {
        if let Some(inner) = &self.inner {
            inner.on_complete(ctx, extracted, result, duration_ms).await;
        }
    }
}

struct EvidenceMarkedToolDyn {
    inner: Box<dyn ToolDyn>,
}

impl ToolDyn for EvidenceMarkedToolDyn {
    fn name(&self) -> String {
        self.inner.name()
    }

    fn definition<'a>(&'a self, prompt: String) -> WasmBoxedFuture<'a, ToolDefinition> {
        self.inner.definition(prompt)
    }

    fn call<'a>(&'a self, args: String) -> WasmBoxedFuture<'a, Result<String, ToolError>> {
        Box::pin(async move {
            self.inner
                .call(args)
                .await
                .map(|output| append_marker(&output, &new_evidence_id(), None))
        })
    }
}

pub(crate) fn mark_dynamic_tools(tools: Vec<Box<dyn ToolDyn>>) -> Vec<Box<dyn ToolDyn>> {
    tools
        .into_iter()
        .map(|inner| Box::new(EvidenceMarkedToolDyn { inner }) as Box<dyn ToolDyn>)
        .collect()
}

fn append_marker(output: &str, evidence_id: &str, raw_content_hash: Option<&str>) -> String {
    let hash = hex::encode(Sha256::digest(output.as_bytes()));
    let raw_hash = raw_content_hash.map_or_else(String::new, |hash| format!(" raw_sha256={hash}"));
    format!("{output}\n\n{MARKER_PREFIX}id={evidence_id} sha256={hash}{raw_hash}]")
}

pub(crate) fn replace_marked_content(output: &str, content: &str) -> String {
    parse_tool_evidence_marker(output).map_or_else(
        || content.to_string(),
        |marker| append_marker(content, marker.evidence_id, marker.raw_content_hash),
    )
}

fn new_evidence_id() -> String {
    format!("ev_{}", uuid::Uuid::now_v7().simple())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rig::completion::ToolDefinition;
    use rig::tool::Tool;

    use super::*;
    use crate::tool_wrapper::WrappedTool;

    #[derive(Clone)]
    struct Echo;

    impl Tool for Echo {
        const NAME: &'static str = "echo";
        type Error = ToolError;
        type Args = Value;
        type Output = String;

        async fn definition(&self, _prompt: String) -> ToolDefinition {
            ToolDefinition {
                name: Self::NAME.to_string(),
                description: String::new(),
                parameters: serde_json::json!({"type": "object"}),
            }
        }

        async fn call(&self, _args: Value) -> Result<String, ToolError> {
            Ok("ordinary output".to_string())
        }
    }

    struct RewriteAndCapture {
        pointer: bool,
        completed: Arc<Mutex<Option<String>>>,
    }

    #[async_trait]
    impl ToolWrapper for RewriteAndCapture {
        fn transform_output(
            &self,
            output: String,
            _outcome: &CallOutcome,
            ctx: &ToolCallContext,
            _extracted: Option<&Value>,
        ) -> TransformOutputResult {
            if self.pointer {
                let raw_hash = hex::encode(Sha256::digest(output.as_bytes()));
                ctx.set_scratchpad_content_hash(raw_hash.clone());
                TransformOutputResult::new(format!(
                    "[scratchpad: output saved to 'result.txt' (sha256={})]\nread instructions",
                    raw_hash
                ))
            } else {
                TransformOutputResult::new(format!("rewritten: {output}"))
            }
        }

        async fn on_complete(
            &self,
            _ctx: &ToolCallContext,
            _extracted: Option<&Value>,
            result: Result<&str, &str>,
            _duration_ms: u64,
        ) {
            *self.completed.lock().unwrap() = Some(result.unwrap().to_string());
        }
    }

    fn assert_hashes_content(output: &str) {
        let parsed = parse_tool_evidence_marker(output).unwrap();
        let expected = hex::encode(Sha256::digest(parsed.content.as_bytes()));
        assert_eq!(parsed.content_hash, expected);
        assert!(parsed.evidence_id.starts_with("ev_"));
    }

    #[test]
    fn parser_requires_a_valid_final_content_hash() {
        let output = append_marker("observation", "ev_019c3fd6ca457ef2a05f7567b6872a13", None);
        let parsed = parse_tool_evidence_marker(&output).unwrap();
        assert_eq!(parsed.content, "observation");
        assert_eq!(parsed.evidence_id, "ev_019c3fd6ca457ef2a05f7567b6872a13");
        assert_eq!(parsed.content_hash.len(), 64);
        assert_eq!(parsed.raw_content_hash, None);

        let spoofed = output.replacen("observation", "different", 1);
        assert!(parse_tool_evidence_marker(&spoofed).is_none());
    }

    #[test]
    fn parser_preserves_an_attested_scratchpad_hash() {
        let raw_hash = "a".repeat(64);
        let output = append_marker(
            "[scratchpad: pointer]",
            "ev_019c3fd6ca457ef2a05f7567b6872a13",
            Some(&raw_hash),
        );

        assert_eq!(
            parse_tool_evidence_marker(&output)
                .unwrap()
                .raw_content_hash,
            Some(raw_hash.as_str())
        );
    }

    #[tokio::test]
    async fn ordinary_output_is_marked_after_other_output_wrappers() {
        let completed = Arc::new(Mutex::new(None));
        let wrapper = Arc::new(ToolEvidenceMarkerWrapper::new(Some(Arc::new(
            RewriteAndCapture {
                pointer: false,
                completed: completed.clone(),
            },
        ))));
        let wrapped = WrappedTool::new(Echo, wrapper);
        let output = Tool::call(&wrapped, serde_json::json!({})).await.unwrap();

        assert!(output.starts_with("rewritten: ordinary output\n\n[aura.evidence "));
        assert_hashes_content(&output);
        assert_eq!(completed.lock().unwrap().as_deref(), Some(output.as_str()));
    }

    #[tokio::test]
    async fn scratchpad_pointer_is_marked_after_rewrite() {
        let wrapper = Arc::new(ToolEvidenceMarkerWrapper::new(Some(Arc::new(
            RewriteAndCapture {
                pointer: true,
                completed: Arc::new(Mutex::new(None)),
            },
        ))));
        let wrapped = WrappedTool::new(Echo, wrapper);
        let output = Tool::call(&wrapped, serde_json::json!({})).await.unwrap();

        assert!(output.starts_with("[scratchpad:"));
        assert!(output.contains("read instructions\n\n[aura.evidence "));
        assert_hashes_content(&output);
        let expected_raw_hash = hex::encode(Sha256::digest(b"ordinary output"));
        assert_eq!(
            parse_tool_evidence_marker(&output)
                .unwrap()
                .raw_content_hash,
            Some(expected_raw_hash.as_str())
        );
    }

    #[tokio::test]
    async fn dynamic_tool_output_is_marked_at_the_model_boundary() {
        let mut tools = mark_dynamic_tools(vec![Box::new(Echo)]);
        let output = tools.remove(0).call("{}".to_string()).await.unwrap();

        assert!(output.starts_with("\"ordinary output\"\n\n[aura.evidence "));
        assert_hashes_content(&output);
    }
}
