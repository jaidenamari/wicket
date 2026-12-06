use crate::prompt::{
    build_judge_system_prompt, build_judge_user_payload, judge_verdict_json_schema,
};
use crate::ratchet::escape_plain_text;
use crate::types::{JudgeInput, JudgeVerdict, Tier};
use regex::Regex;
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub trait Judge: Send + Sync {
    fn provider(&self) -> &str;
    fn model(&self) -> &str;
    fn evaluate(&self, input: &JudgeInput, timeout: Duration) -> Result<String, String>;
}

pub struct StaticJudge {
    pub bound_provider: String,
    pub bound_model: String,
    pub response: Result<String, String>,
}

impl Judge for StaticJudge {
    fn provider(&self) -> &str {
        &self.bound_provider
    }
    fn model(&self) -> &str {
        &self.bound_model
    }
    fn evaluate(&self, _input: &JudgeInput, _timeout: Duration) -> Result<String, String> {
        self.response.clone()
    }
}

/// Deterministic offline stand-in (`wicket-offline/heuristic-v1`) for zero-credential local CLI previews and CI tests.
pub struct HeuristicStubJudge {
    pub model_name: String,
}

impl Default for HeuristicStubJudge {
    fn default() -> Self {
        Self {
            model_name: "heuristic-v1".to_string(),
        }
    }
}

impl Judge for HeuristicStubJudge {
    fn provider(&self) -> &str {
        "wicket-offline"
    }
    fn model(&self) -> &str {
        &self.model_name
    }
    fn evaluate(&self, input: &JudgeInput, _timeout: Duration) -> Result<String, String> {
        let mut cited = Vec::new();
        let mut human_checks = Vec::new();
        let mut reasons = Vec::new();
        let mut conv_tier = Tier::Low;
        let mut test_tier = Tier::Low;
        let mut blast_tier = Tier::Low;

        let empty_catch_re = Regex::new(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}").expect("static regex");
        for f in &input.manifest.files {
            for line in &f.added_lines {
                if empty_catch_re.is_match(line)
                    && input.allowed_convention_ids.iter().any(|c| c == "CONV-05")
                {
                    cited.push("CONV-05".to_string());
                    conv_tier = Tier::High;
                    reasons.push("CONV-05: empty catch block swallows error".to_string());
                }
            }
        }

        let mut max_ratio = 3.0f64;
        let configured_ratios: Vec<f64> = input
            .slice
            .shapes
            .iter()
            .filter_map(|s| input.test_obligations.get(s))
            .map(|ob| ob.max_test_to_code_ratio)
            .filter(|r| r.is_finite())
            .collect();
        if !configured_ratios.is_empty() {
            max_ratio = configured_ratios.into_iter().fold(f64::INFINITY, f64::min);
        }

        let test_bloat = (input.slice.mock_signal_count > 2
            && input.slice.mock_signal_count > input.slice.assertion_signal_count)
            || (input.slice.prod_changed_lines > 0 && input.slice.test_to_code_ratio > max_ratio);

        if test_bloat {
            test_tier = test_tier.max(Tier::Medium);
            reasons.push(format!(
                "Mock-heavy or >{max_ratio}x test:code ratio detected"
            ));
        }

        if input.slice.shapes.iter().any(|s| s.contains("stateful"))
            && input.slice.test_changed_lines == 0
        {
            test_tier = test_tier.max(Tier::Medium);
            human_checks.push(
                "Verify happy-path and error-state behavior on touched stateful workflow"
                    .to_string(),
            );
        }

        if input
            .slice
            .shapes
            .iter()
            .any(|s| s.contains("irreversible"))
        {
            blast_tier = Tier::High;
            human_checks.push("Verify migration lock/timeout safety and rollback path".to_string());
        }

        let verdict = JudgeVerdict {
            provider: "wicket-offline".to_string(),
            model: self.model_name.clone(),
            conv_tier,
            cited_convention_ids: cited,
            test_tier,
            test_bloat,
            human_checks,
            blast_tier,
            reasons,
        };
        serde_json::to_string(&verdict).map_err(|e| e.to_string())
    }
}

pub fn read_bounded_reader<R: Read>(reader: R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("HTTP read failed: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("Judge HTTP response exceeded {max_bytes} bytes"));
    }
    String::from_utf8(buf).map_err(|e| format!("Invalid UTF-8 in HTTP response: {e}"))
}

fn format_http_error(prefix: &str, status: u16, body_raw: &str) -> String {
    let trimmed = body_raw.trim();
    if trimmed.is_empty() {
        return format!("{prefix}: HTTP {status}");
    }
    let detail = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(err_obj) = val.get("error").and_then(Value::as_object) {
            let err_type = err_obj
                .get("type")
                .and_then(Value::as_str)
                .map(|s| escape_plain_text(s, 64))
                .unwrap_or_default();
            let err_msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .map(|s| escape_plain_text(s, 200))
                .unwrap_or_default();
            if !err_type.is_empty() && !err_msg.is_empty() {
                format!("{err_type}: {err_msg}")
            } else if !err_msg.is_empty() {
                err_msg
            } else {
                err_type
            }
        } else if let Some(err_code) = val.get("error").and_then(Value::as_str) {
            let code = escape_plain_text(err_code, 64);
            let desc = val
                .get("error_description")
                .and_then(Value::as_str)
                .map(|s| escape_plain_text(s, 200))
                .unwrap_or_default();
            if !desc.is_empty() {
                format!("{code}: {desc}")
            } else {
                code
            }
        } else {
            escape_plain_text(trimmed, 200)
        }
    } else {
        escape_plain_text(trimmed, 200)
    };

    if detail.is_empty() {
        format!("{prefix}: HTTP {status}")
    } else {
        format!("{prefix}: HTTP {status} ({detail})")
    }
}

fn send_json_with_bounded_read(
    req: ureq::Request,
    body: Option<&Value>,
    max_bytes: usize,
    error_prefix: &str,
) -> Result<String, String> {
    let res = match body {
        Some(b) => req.send_json(b.clone()),
        None => req.call(),
    };
    match res {
        Ok(resp) => read_bounded_reader(resp.into_reader(), max_bytes),
        Err(ureq::Error::Status(code, resp)) => {
            let err_body = read_bounded_reader(resp.into_reader(), 4096).unwrap_or_default();
            Err(format_http_error(error_prefix, code, &err_body))
        }
        Err(ureq::Error::Transport(t)) => Err(format!("{error_prefix} transport error: {t}")),
    }
}

#[derive(Debug, Clone)]
pub struct AnthropicWifConfig {
    pub federation_rule_id: String,
    pub organization_id: String,
    pub service_account_id: String,
    pub workspace_id: Option<String>,
    pub identity_token_file: Option<String>,
    pub oidc_request_url: Option<String>,
    pub oidc_request_token: Option<String>,
}

pub struct AnthropicJudge {
    pub api_key: String,
    pub auth_token: String,
    pub wif: Option<AnthropicWifConfig>,
    pub model_name: String,
    pub base_url: String,
    pub api_version: String,
    pub max_response_bytes: usize,
}

impl AnthropicJudge {
    pub fn from_env(model_override: Option<&str>) -> Self {
        let model_name = model_override
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| env::var("ANTHROPIC_MODEL").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "claude-opus-5-5".to_string());
        let base_url = env::var("ANTHROPIC_BASE_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.anthropic.com".to_string())
            .trim_end_matches('/')
            .to_string();
        let api_version = env::var("ANTHROPIC_API_VERSION")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "2026-10-21".to_string());

        let fed_rule = env::var("ANTHROPIC_FEDERATION_RULE_ID").unwrap_or_default();
        let org_id = env::var("ANTHROPIC_ORGANIZATION_ID").unwrap_or_default();
        let svc_id = env::var("ANTHROPIC_SERVICE_ACCOUNT_ID").unwrap_or_default();
        let wif = if !fed_rule.is_empty() && !org_id.is_empty() && !svc_id.is_empty() {
            Some(AnthropicWifConfig {
                federation_rule_id: fed_rule,
                organization_id: org_id,
                service_account_id: svc_id,
                workspace_id: env::var("ANTHROPIC_WORKSPACE_ID")
                    .ok()
                    .filter(|s| !s.is_empty()),
                identity_token_file: env::var("ANTHROPIC_IDENTITY_TOKEN_FILE")
                    .ok()
                    .filter(|s| !s.is_empty()),
                oidc_request_url: env::var("ACTIONS_ID_TOKEN_REQUEST_URL")
                    .ok()
                    .filter(|s| !s.is_empty()),
                oidc_request_token: env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                    .ok()
                    .filter(|s| !s.is_empty()),
            })
        } else {
            None
        };

        Self {
            api_key: env::var("ANTHROPIC_API_KEY").unwrap_or_default(),
            auth_token: env::var("ANTHROPIC_AUTH_TOKEN").unwrap_or_default(),
            wif,
            model_name,
            base_url,
            api_version,
            max_response_bytes: 262_144,
        }
    }

    fn exchange_wif_token(
        &self,
        agent: &ureq::Agent,
        wif: &AnthropicWifConfig,
    ) -> Result<String, String> {
        let assertion = if let Some(path) = &wif.identity_token_file {
            fs::read_to_string(path)
                .map_err(|e| format!("Failed reading ANTHROPIC_IDENTITY_TOKEN_FILE: {e}"))?
                .trim()
                .to_string()
        } else if let (Some(url), Some(req_tok)) = (&wif.oidc_request_url, &wif.oidc_request_token)
        {
            let sep = if url.contains('?') { "&" } else { "?" };
            let full_url = format!("{url}{sep}audience=https%3A%2F%2Fapi.anthropic.com");
            let req = agent
                .get(&full_url)
                .set("authorization", &format!("Bearer {req_tok}"))
                .set("accept", "application/json");
            let raw = send_json_with_bounded_read(req, None, 32_768, "GitHub OIDC token request")?;
            let val: Value =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid OIDC JSON: {e}"))?;
            val.get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "GitHub OIDC response contained no token value".to_string())?
                .to_string()
        } else {
            return Err(
                "Anthropic WIF requires ANTHROPIC_IDENTITY_TOKEN_FILE or ACTIONS_ID_TOKEN_REQUEST_URL + ACTIONS_ID_TOKEN_REQUEST_TOKEN"
                    .to_string(),
            );
        };

        let mut payload = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "federation_rule_id": wif.federation_rule_id,
            "organization_id": wif.organization_id,
            "service_account_id": wif.service_account_id,
        });
        if let Some(ws) = &wif.workspace_id {
            payload["workspace_id"] = Value::String(ws.clone());
        }

        let req = agent
            .post(&format!("{}/v1/oauth/token", self.base_url))
            .set("content-type", "application/json");
        let raw = send_json_with_bounded_read(
            req,
            Some(&payload),
            32_768,
            "Anthropic WIF token exchange",
        )?;
        let val: Value =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid WIF token JSON: {e}"))?;
        val.get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Anthropic WIF exchange returned no access_token".to_string())
            .map(str::to_string)
    }
}

impl Judge for AnthropicJudge {
    fn provider(&self) -> &str {
        "anthropic"
    }
    fn model(&self) -> &str {
        &self.model_name
    }
    fn evaluate(&self, input: &JudgeInput, timeout: Duration) -> Result<String, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout.min(Duration::from_secs(15)))
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();

        let mut req = agent
            .post(&format!("{}/v1/messages", self.base_url))
            .set("content-type", "application/json")
            .set("anthropic-version", &self.api_version);

        if !self.api_key.is_empty() {
            req = req.set("x-api-key", &self.api_key);
        } else if !self.auth_token.is_empty() {
            req = req.set("authorization", &format!("Bearer {}", self.auth_token));
        } else if let Some(wif) = &self.wif {
            let bearer = self.exchange_wif_token(&agent, wif)?;
            req = req.set("authorization", &format!("Bearer {bearer}"));
        } else {
            return Err(
                "Missing Anthropic credentials (configure Workload Identity Federation env vars or ANTHROPIC_API_KEY)"
                    .to_string(),
            );
        }

        // Anthropic API 2026-10-21 forbids `temperature`/`top_p`/`top_k` (returns HTTP 400)
        // and counts `claude-opus-5-5` adaptive thinking tokens toward `max_tokens`.
        let payload = json!({
            "model": self.model_name,
            "max_tokens": 8192,
            "system": build_judge_system_prompt(input),
            "messages": [
                {
                    "role": "user",
                    "content": build_judge_user_payload(input)?
                }
            ]
        });

        let wire =
            send_json_with_bounded_read(req, Some(&payload), self.max_response_bytes, "Anthropic")?;
        let body: Value =
            serde_json::from_str(&wire).map_err(|e| format!("Invalid Anthropic JSON: {e}"))?;

        if body.get("stop_reason").and_then(Value::as_str) == Some("max_tokens") {
            return Err("Anthropic response truncated at max_tokens".to_string());
        }

        let text = body
            .get("content")
            .and_then(Value::as_array)
            .map(|blocks| {
                blocks
                    .iter()
                    .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();

        let unfenced = text
            .trim()
            .trim_start_matches("```json")
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim();

        let Some(start) = unfenced.find('{') else {
            return Err("Anthropic response contained no JSON object".to_string());
        };
        let Some(end) = unfenced.rfind('}') else {
            return Err("Anthropic response contained no closing JSON brace".to_string());
        };
        let mut parsed: Value = serde_json::from_str(&unfenced[start..=end])
            .map_err(|e| format!("Anthropic inner JSON parse error: {e}"))?;
        let Some(map) = parsed.as_object_mut() else {
            return Err("Anthropic JSON output was not an object".to_string());
        };
        map.insert(
            "provider".to_string(),
            Value::String("anthropic".to_string()),
        );
        map.insert("model".to_string(), Value::String(self.model_name.clone()));
        serde_json::to_string(&parsed).map_err(|e| e.to_string())
    }
}

pub struct OpenAiCompatJudge {
    pub provider_name: String,
    pub model_name: String,
    pub api_key: String,
    pub base_url: String,
    pub max_response_bytes: usize,
}

impl OpenAiCompatJudge {
    pub fn openai_from_env(model_override: Option<&str>) -> Self {
        Self {
            provider_name: "openai".to_string(),
            model_name: model_override
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| env::var("OPENAI_MODEL").ok().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "gpt-5".to_string()),
            api_key: env::var("OPENAI_API_KEY").unwrap_or_default(),
            base_url: env::var("OPENAI_BASE_URL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://api.openai.com/v1".to_string())
                .trim_end_matches('/')
                .to_string(),
            max_response_bytes: 65_536,
        }
    }

    pub fn deepseek_from_env(model_override: Option<&str>) -> Self {
        Self {
            provider_name: "deepseek".to_string(),
            model_name: model_override
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| "deepseek-chat".to_string()),
            api_key: env::var("DEEPSEEK_API_KEY").unwrap_or_default(),
            base_url: "https://api.deepseek.com".to_string(),
            max_response_bytes: 65_536,
        }
    }
}

impl Judge for OpenAiCompatJudge {
    fn provider(&self) -> &str {
        &self.provider_name
    }
    fn model(&self) -> &str {
        &self.model_name
    }
    fn evaluate(&self, input: &JudgeInput, timeout: Duration) -> Result<String, String> {
        if self.api_key.is_empty() {
            return Err(format!("Missing API key for {}", self.provider_name));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout.min(Duration::from_secs(15)))
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();

        let payload = json!({
            "model": self.model_name,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": build_judge_system_prompt(input) },
                { "role": "user", "content": build_judge_user_payload(input)? }
            ]
        });

        let req = agent
            .post(&format!("{}/chat/completions", self.base_url))
            .set("content-type", "application/json")
            .set("authorization", &format!("Bearer {}", self.api_key));

        let wire = send_json_with_bounded_read(
            req,
            Some(&payload),
            self.max_response_bytes,
            &self.provider_name,
        )?;
        let body: Value =
            serde_json::from_str(&wire).map_err(|e| format!("Invalid OpenAI JSON: {e}"))?;
        let text = body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let Some(start) = text.find('{') else {
            return Err(format!(
                "{} response contained no JSON object",
                self.provider_name
            ));
        };
        let Some(end) = text.rfind('}') else {
            return Err(format!(
                "{} response contained no closing JSON brace",
                self.provider_name
            ));
        };
        let mut parsed: Value = serde_json::from_str(&text[start..=end])
            .map_err(|e| format!("{} inner JSON parse error: {e}", self.provider_name))?;
        let Some(map) = parsed.as_object_mut() else {
            return Err(format!(
                "{} JSON output was not an object",
                self.provider_name
            ));
        };
        map.insert(
            "provider".to_string(),
            Value::String(self.provider_name.clone()),
        );
        map.insert("model".to_string(), Value::String(self.model_name.clone()));
        serde_json::to_string(&parsed).map_err(|e| e.to_string())
    }
}

/// Terminate an isolated subprocess and its entire POSIX process group (`-pid`).
pub fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            let _ = Command::new("kill")
                .args(["-9", &format!("-{pid}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub struct SubprocessJudge {
    pub provider_name: String,
    pub model_name: String,
    pub program: String,
    pub args: Vec<String>,
    pub stdin_payload_mode: SubprocessStdinMode,
    pub max_stdout_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubprocessStdinMode {
    RawJudgeInputJson,
    FormattedPromptText,
}

impl SubprocessJudge {
    pub fn claude_cli(model_override: Option<&str>) -> Self {
        let model = model_override
            .filter(|s| !s.is_empty())
            .unwrap_or("claude-opus-5-5")
            .to_string();
        Self {
            provider_name: "claude-cli".to_string(),
            model_name: model.clone(),
            program: "claude".to_string(),
            args: vec![
                "-p".to_string(),
                "--output-format".to_string(),
                "json".to_string(),
                "--json-schema".to_string(),
                judge_verdict_json_schema(),
                "--tools".to_string(),
                "".to_string(),
                "--no-session-persistence".to_string(),
                "--model".to_string(),
                model,
            ],
            stdin_payload_mode: SubprocessStdinMode::FormattedPromptText,
            max_stdout_bytes: 131_072,
        }
    }
}

impl Judge for SubprocessJudge {
    fn provider(&self) -> &str {
        &self.provider_name
    }
    fn model(&self) -> &str {
        &self.model_name
    }
    fn evaluate(&self, input: &JudgeInput, timeout: Duration) -> Result<String, String> {
        let stdin_bytes = match self.stdin_payload_mode {
            SubprocessStdinMode::RawJudgeInputJson => {
                serde_json::to_vec(input).map_err(|e| e.to_string())?
            }
            SubprocessStdinMode::FormattedPromptText => {
                let sys = build_judge_system_prompt(input);
                let usr = build_judge_user_payload(input)?;
                format!("{sys}\n\n{usr}").into_bytes()
            }
        };

        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .current_dir(env::temp_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning {}: {e}", self.program))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&stdin_bytes);
        }

        let stdout_pipe = child.stdout.take().ok_or("Missing child stdout")?;
        let stderr_pipe = child.stderr.take().ok_or("Missing child stderr")?;
        let max_bytes = self.max_stdout_bytes;
        let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = stdout_tx.send(read_bounded_reader(stdout_pipe, max_bytes));
        });
        thread::spawn(move || {
            let _ = read_bounded_reader(stderr_pipe, 32_768);
        });

        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    let stdout_res = match stdout_rx.recv_timeout(rem) {
                        Ok(res) => res,
                        Err(_) => {
                            kill_process_tree(&mut child);
                            return Err(format!("Judge timed out after {}ms", timeout.as_millis()));
                        }
                    };
                    kill_process_tree(&mut child);
                    let stdout_str = stdout_res?;
                    if !status.success() {
                        return Err(format!(
                            "Subprocess {} exited with status {}",
                            self.program, status
                        ));
                    }
                    let trimmed = stdout_str.trim();
                    let Some(start) = trimmed.find('{') else {
                        return Err("Subprocess stdout contained no JSON object".to_string());
                    };
                    let Some(end) = trimmed.rfind('}') else {
                        return Err("Subprocess stdout contained no closing JSON brace".to_string());
                    };
                    let mut parsed: Value = serde_json::from_str(&trimmed[start..=end])
                        .map_err(|e| format!("Subprocess JSON parse error: {e}"))?;
                    // Unwrap `claude -p --output-format json` `{ "structured_output": {...} }` if present
                    if let Some(so) = parsed.get("structured_output").cloned() {
                        parsed = so;
                    }
                    if let Some(map) = parsed.as_object_mut() {
                        map.insert(
                            "provider".to_string(),
                            Value::String(self.provider_name.clone()),
                        );
                        map.insert("model".to_string(), Value::String(self.model_name.clone()));
                    }
                    return serde_json::to_string(&parsed).map_err(|e| e.to_string());
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        kill_process_tree(&mut child);
                        return Err(format!("Judge timed out after {}ms", timeout.as_millis()));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    kill_process_tree(&mut child);
                    return Err(format!("Error waiting on subprocess: {e}"));
                }
            }
        }
    }
}

pub fn resolve_configured_judges(spec_csv: &str) -> Result<Vec<Box<dyn Judge>>, String> {
    let items: Vec<&str> = spec_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<Box<dyn Judge>> = Vec::new();
    for item in items {
        let (kind, model_opt) = match item.split_once(':') {
            Some((k, m)) => (k.trim(), Some(m.trim())),
            None => (item, None),
        };
        match kind {
            "offline" => out.push(Box::new(HeuristicStubJudge {
                model_name: model_opt
                    .filter(|s| !s.is_empty())
                    .unwrap_or("heuristic-v1")
                    .to_string(),
            })),
            "anthropic" => out.push(Box::new(AnthropicJudge::from_env(model_opt))),
            "openai" => out.push(Box::new(OpenAiCompatJudge::openai_from_env(model_opt))),
            "deepseek" => out.push(Box::new(OpenAiCompatJudge::deepseek_from_env(model_opt))),
            "claude-cli" => out.push(Box::new(SubprocessJudge::claude_cli(model_opt))),
            other => {
                return Err(format!(
                    "Unknown judge adapter '{other}' (supported: anthropic, openai, deepseek, claude-cli, offline)"
                ));
            }
        }
    }
    Ok(out)
}
