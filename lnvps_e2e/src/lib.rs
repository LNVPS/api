//! E2E integration tests for LNVPS API endpoints.
//!
//! These tests run against a local server by default and verify that all
//! endpoints return expected HTTP status codes and response shapes.
//! Includes CRUD lifecycle tests for admin resources and RBAC permission tests.
//!
//! # Environment Variables
//!
//! - `LNVPS_API_URL` — Base URL for the user API (default: `http://localhost:8000`)
//! - `LNVPS_ADMIN_API_URL` — Base URL for the admin API (default: `http://localhost:8001`)
//! - `LNVPS_DB_URL` — Database connection string (default: `mysql://root:root@localhost:3376/lnvps`)
//! - `NOSTR_SECRET_KEY` — Hex-encoded Nostr secret key for user API auth (random key generated if unset)
//! - `ADMIN_NOSTR_SECRET_KEY` — Hex-encoded Nostr secret key for admin API auth (random key generated if unset)

mod admin_api;
mod agent_chat;
mod api_tokens;
mod app_backups;
pub mod client;
mod credit;
pub mod db;
mod discounts;
mod lifecycle;
pub mod lightning;
pub mod nip98;
pub mod onchain;
mod rbac;
mod scruple;
pub mod soft_authenticator;
/// A disposable marketplace-node stack on real namespaces.
pub mod stack;
mod user_api;
mod vm_user_data;
mod vpn;
mod webauthn;
pub mod worker;
