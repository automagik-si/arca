//! Discovery, signed proposals and redacted progress use the same reads as MCP.
use crate::Failure;
use serde_json::Value;

pub fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    crate::cmd_provider::read("absorb", args)
}
