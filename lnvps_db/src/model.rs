use crate::comma_separated::CommaSeparated;
use crate::encrypted_string::EncryptedString;
use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Type};
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::path::PathBuf;
use std::str::FromStr;
use url::Url;

/// How a user authenticates / what their `pubkey` represents.
#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum AccountType {
    /// Native Nostr account. `pubkey` is a real 32-byte schnorr x-only public
    /// key and can be used for NIP-17 DMs, npub display, event signing, etc.
    #[default]
    Nostr = 0,
    /// External OAuth/OIDC account. `pubkey` is a synthetic
    /// `sha256("{provider}:{subject}")` identifier used only as an opaque
    /// primary identity — it is NOT a real Nostr key and must never be treated
    /// as one (no NIP-17, no npub, no signing).
    OAuth = 1,
    /// Passwordless WebAuthn / passkey account. `pubkey` is a synthetic
    /// `sha256("webauthn:{user_handle}")` identifier derived from the
    /// credential's user handle — like [`AccountType::OAuth`] it is NOT a real
    /// Nostr key. The account's login factors live in `user_webauthn_credentials`.
    Webauthn = 2,
}

impl Display for AccountType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountType::Nostr => write!(f, "nostr"),
            AccountType::OAuth => write!(f, "oauth"),
            AccountType::Webauthn => write!(f, "webauthn"),
        }
    }
}

#[derive(FromRow, Clone, Debug, Default)]
/// Users who buy VM's
pub struct User {
    /// Unique ID of this user (database generated)
    pub id: u64,
    /// The nostr public key for this user (or a synthetic identifier for
    /// non-Nostr accounts — see [`User::account_type`]).
    pub pubkey: Vec<u8>,
    /// Whether this user is a native Nostr account or an external OAuth account.
    /// Determines whether `pubkey` is a usable Nostr key.
    #[sqlx(default)]
    pub account_type: AccountType,
    /// When this user first started using the service (first login)
    pub created: DateTime<Utc>,
    /// Users email address for notifications (encrypted)
    pub email: EncryptedString,
    /// SHA-256 hash of lowercased+trimmed email for lookups (32 bytes)
    pub email_hash: Option<Vec<u8>>,
    /// Whether the email address has been verified
    pub email_verified: bool,
    /// Token used for email address verification (empty string means no pending verification)
    pub email_verify_token: String,
    /// When the pending `email_verify_token` was issued. `None` when there is
    /// no pending verification (or for tokens issued before this was tracked,
    /// which are treated as expired).
    #[sqlx(default)]
    pub email_verify_sent: Option<DateTime<Utc>>,
    /// Monotonic counter embedded in issued session (Bearer) tokens. Bumping it
    /// invalidates every outstanding session for this user, which is the only
    /// way to revoke a stateless JWT before it expires.
    #[sqlx(default)]
    pub session_version: u32,
    /// If user should be contacted via NIP-17 for notifications
    pub contact_nip17: bool,
    /// If user should be contacted via email for notifications
    pub contact_email: bool,
    /// If user should be contacted via Telegram for notifications
    pub contact_telegram: bool,
    /// Telegram chat id to deliver messages to (set once the account is linked)
    pub telegram_chat_id: Option<i64>,
    /// One-time token used to link a Telegram chat to this account.
    /// Empty/`None` once linking has completed.
    pub telegram_link_token: Option<String>,
    /// If user should be contacted via WhatsApp for notifications
    pub contact_whatsapp: bool,
    /// WhatsApp phone number in E.164 format (e.g. `+15551234567`)
    pub whatsapp_number: Option<String>,
    /// Whether the WhatsApp number has been verified
    pub whatsapp_verified: bool,
    /// Pending one-time verification code sent to the WhatsApp number, stored
    /// as a SHA-256 hash (see [`crate::hash_verify_token`]).
    /// `None` once verification has completed.
    pub whatsapp_verify_code: Option<String>,
    /// Failed confirmation attempts against the pending WhatsApp code. The
    /// code is invalidated after a small number of failures so the 6-digit
    /// space cannot be brute-forced online.
    pub whatsapp_verify_attempts: u8,
    /// Users country
    pub country_code: Option<String>,
    /// Name to show on invoices
    pub billing_name: Option<EncryptedString>,
    /// Billing address line 1
    pub billing_address_1: Option<EncryptedString>,
    /// Billing address line 2
    pub billing_address_2: Option<EncryptedString>,
    /// Billing city
    pub billing_city: Option<EncryptedString>,
    /// Billing state/county
    pub billing_state: Option<EncryptedString>,
    /// Billing postcode/zip
    pub billing_postcode: Option<EncryptedString>,
    /// Billing tax id
    pub billing_tax_id: Option<EncryptedString>,
    /// Country (ISO 3166-1 alpha-3) resolved from the client's IP address.
    ///
    /// This is an *independent* place-of-supply evidence signal for EU VAT,
    /// captured automatically and stored separately from the self-declared
    /// `country_code` so the two can be compared / conflicts flagged.
    #[sqlx(default)]
    pub geo_country_code: Option<String>,
    /// Last client IP address geolocation was resolved from.
    #[sqlx(default)]
    pub geo_ip: Option<String>,
    /// When the geolocation was last resolved.
    #[sqlx(default)]
    pub geo_updated: Option<DateTime<Utc>>,
}

/// A contact channel a user has both opted into and supplied the data for.
///
/// This mirrors the `wants()` rule of each notification channel, but is pure
/// user data: it says nothing about whether the *server* has that channel
/// configured. Used to report how (or whether) a bulk-message recipient can be
/// reached before anything is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactMethod {
    Nip17,
    Email,
    Telegram,
    Whatsapp,
}

impl Display for ContactMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ContactMethod::Nip17 => write!(f, "nip17"),
            ContactMethod::Email => write!(f, "email"),
            ContactMethod::Telegram => write!(f, "telegram"),
            ContactMethod::Whatsapp => write!(f, "whatsapp"),
        }
    }
}

impl User {
    /// Contact channels this user can actually be reached on.
    ///
    /// An empty result means the user has no usable contact method at all, and
    /// a notification addressed to them would be silently dropped.
    pub fn contact_methods(&self) -> Vec<ContactMethod> {
        let mut methods = Vec::new();
        // Only native Nostr accounts have a real key to DM; OAuth/WebAuthn
        // accounts store a synthetic pubkey that is not a valid Nostr key.
        if self.contact_nip17 && self.account_type == AccountType::Nostr {
            methods.push(ContactMethod::Nip17);
        }
        if self.contact_email && !self.email.is_empty() {
            methods.push(ContactMethod::Email);
        }
        if self.contact_telegram && self.telegram_chat_id.is_some() {
            methods.push(ContactMethod::Telegram);
        }
        if self.contact_whatsapp && self.whatsapp_verified && self.whatsapp_number.is_some() {
            methods.push(ContactMethod::Whatsapp);
        }
        methods
    }
}

/// Recipient selection for an admin bulk message.
///
/// Every populated field contributes users to the recipient set; the sets are
/// unioned and de-duplicated by user id, so a user owning several affected VMs
/// is messaged once. An empty target means "every active customer".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkMessageTarget {
    /// Explicit user ids. Unlike the other filters these are taken as given —
    /// the user need not currently own a VM.
    #[serde(default)]
    pub user_ids: Option<Vec<u64>>,
    /// Owners of these VMs.
    #[serde(default)]
    pub vm_ids: Option<Vec<u64>>,
    /// Owners of any non-deleted VM on these hosts.
    #[serde(default)]
    pub host_ids: Option<Vec<u64>>,
    /// Owners of any non-deleted VM in these regions.
    #[serde(default)]
    pub region_ids: Option<Vec<u64>>,
}

impl BulkMessageTarget {
    /// Whether this target selects nothing in particular, i.e. every active
    /// customer. A target whose only populated lists are empty counts as empty
    /// too, so `{"host_ids": []}` cannot accidentally message the whole
    /// platform... see [`BulkMessageTarget::is_explicitly_empty`].
    pub fn is_empty(&self) -> bool {
        self.lists().all(|l| l.is_none())
    }

    /// Whether the caller passed at least one filter list but every one of them
    /// is empty. That resolves to zero recipients, and is treated as an error
    /// rather than as "message everyone".
    pub fn is_explicitly_empty(&self) -> bool {
        !self.is_empty() && self.lists().flatten().all(|l| l.is_empty())
    }

    fn lists(&self) -> impl Iterator<Item = Option<&Vec<u64>>> {
        [
            self.user_ids.as_ref(),
            self.vm_ids.as_ref(),
            self.host_ids.as_ref(),
            self.region_ids.as_ref(),
        ]
        .into_iter()
    }
}

/// A saved payment method for off-session (merchant-initiated) automatic
/// renewals. Provider-agnostic. Stores only opaque provider token references
/// (encrypted) plus non-sensitive card metadata (brand/last4/expiry) — never
/// card PAN/CVV.
#[derive(FromRow, Clone, Debug, Default)]
pub struct UserPaymentMethod {
    pub id: u64,
    pub user_id: u64,
    pub created: DateTime<Utc>,
    /// Payment processor (e.g. `revolut`)
    pub provider: String,
    /// Optional user-defined label to distinguish multiple methods
    pub name: Option<String>,
    /// Encrypted provider customer id owning the saved method (None for
    /// providers without one, e.g. NWC)
    pub external_customer_id: Option<EncryptedString>,
    /// Encrypted reusable payment method id charged off-session
    pub external_id: EncryptedString,
    #[sqlx(default)]
    pub gateway_method_id: Option<u64>,
    pub card_brand: Option<String>,
    pub card_last_four: Option<String>,
    pub exp_month: Option<u16>,
    pub exp_year: Option<u16>,
    /// Default method for this provider
    pub is_default: bool,
    /// Whether this method is usable (disabled when expired/revoked)
    pub enabled: bool,
}

impl UserPaymentMethod {
    /// Whether the card has expired as of the given year/month (1-based month).
    /// Methods without expiry data are treated as non-expiring.
    pub fn is_expired(&self, year: u16, month: u16) -> bool {
        match (self.exp_year, self.exp_month) {
            (Some(ey), Some(em)) => (ey, em) < (year, month),
            _ => false,
        }
    }
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct UserSshKey {
    pub id: u64,
    pub name: String,
    pub user_id: u64,
    pub created: DateTime<Utc>,
    pub key_data: EncryptedString,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct ApiToken {
    pub id: u64,
    pub user_id: u64,
    pub name: String,
    pub token_hash: String,
    pub scope: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
    pub last_ip: Option<String>,
}

/// A registered WebAuthn / passkey credential belonging to a
/// [`AccountType::Webauthn`] account. One account may have several (e.g. one
/// per device).
#[derive(FromRow, Clone, Debug, Default)]
pub struct WebauthnCredential {
    pub id: u64,
    /// Owning user id.
    pub user_id: u64,
    /// Raw credential id bytes (unique across all accounts).
    pub cred_id: Vec<u8>,
    /// JSON-serialised `webauthn_rs::prelude::Passkey`. This is the source of
    /// truth for the credential's public key and signature counter; it is
    /// re-serialised after each successful authentication.
    pub passkey: String,
    /// Optional user-facing label for the credential/device.
    pub name: Option<String>,
    pub created: DateTime<Utc>,
    /// When the credential was last used to authenticate.
    pub last_used: Option<DateTime<Utc>>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct AdminUserInfo {
    #[sqlx(flatten)]
    pub user_info: User,
    // Admin-specific fields
    pub vm_count: i64,
    pub is_admin: bool,
    /// Whether the user has an NWC payment method configured (computed)
    pub has_nwc: bool,
}

#[derive(Clone, Debug, sqlx::Type, Default, PartialEq, Eq)]
#[repr(u16)]
/// The type of VM host
pub enum VmHostKind {
    #[default]
    Proxmox = 0,
    LibVirt = 1,
    /// A libvirt host owned by a third-party marketplace operator, controlled
    /// over the node daemon's outbound control channel rather than dialled into
    /// directly. See `vm_host.marketplace_node_id`.
    MarketplaceNode = 2,

    Dummy = u16::MAX,
}

impl Display for VmHostKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            VmHostKind::Proxmox => write!(f, "proxmox"),
            VmHostKind::LibVirt => write!(f, "libvirt"),
            VmHostKind::MarketplaceNode => write!(f, "marketplace_node"),
            VmHostKind::Dummy => write!(f, "dummy"),
        }
    }
}

/// CPU manufacturer
#[derive(Clone, Debug, sqlx::Type, PartialEq, Eq, Default, Copy)]
#[repr(u16)]
pub enum CpuMfg {
    #[default]
    Unknown = 0,
    Intel = 1,
    Amd = 2,
    Apple = 3,
    Nvidia = 4,
    Arm = 5,
}

impl Display for CpuMfg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CpuMfg::Unknown => write!(f, "unknown"),
            CpuMfg::Intel => write!(f, "intel"),
            CpuMfg::Amd => write!(f, "amd"),
            CpuMfg::Apple => write!(f, "apple"),
            CpuMfg::Nvidia => write!(f, "nvidia"),
            CpuMfg::Arm => write!(f, "arm"),
        }
    }
}

impl std::str::FromStr for CpuMfg {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "intel" => Ok(CpuMfg::Intel),
            "amd" => Ok(CpuMfg::Amd),
            "apple" => Ok(CpuMfg::Apple),
            "nvidia" => Ok(CpuMfg::Nvidia),
            "arm" => Ok(CpuMfg::Arm),
            "unknown" => Ok(CpuMfg::Unknown),
            _ => Err(()),
        }
    }
}

/// CPU architecture
#[derive(Clone, Debug, sqlx::Type, PartialEq, Eq, Default, Copy)]
#[repr(u16)]
pub enum CpuArch {
    #[default]
    Unknown = 0,
    X86_64 = 1,
    ARM64 = 2,
}

impl Display for CpuArch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CpuArch::Unknown => write!(f, "unknown"),
            CpuArch::X86_64 => write!(f, "x86_64"),
            CpuArch::ARM64 => write!(f, "arm64"),
        }
    }
}

impl std::str::FromStr for CpuArch {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "x86_64" | "x86-64" | "amd64" => Ok(CpuArch::X86_64),
            "arm64" | "aarch64" => Ok(CpuArch::ARM64),
            "unknown" => Ok(CpuArch::Unknown),
            _ => Err(()),
        }
    }
}

/// CPU feature flags relevant for workload capability
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CpuFeature {
    // ── SIMD instruction sets (x86) ──────────────────────────────────────────
    SSE,
    SSE2,
    SSE3,
    SSSE3,
    SSE4_1,
    SSE4_2,
    AVX,
    AVX2,
    /// Fused Multiply-Add (FMA3)
    FMA,
    /// Half-precision floating point conversion
    F16C,
    /// AVX-512 Foundation
    AVX512F,
    /// AVX-512 Vector Neural Network Instructions (ML inference)
    AVX512VNNI,
    /// AVX-512 BFloat16 (ML training/inference)
    AVX512BF16,
    /// AVX-VNNI (VEX-encoded, non-AVX-512) - Alder Lake+
    AVXVNNI,

    // ── SIMD instruction sets (ARM) ──────────────────────────────────────────
    /// ARM NEON SIMD
    NEON,
    /// ARM Scalable Vector Extension
    SVE,
    /// ARM SVE2
    SVE2,

    // ── Cryptographic acceleration ───────────────────────────────────────────
    /// AES-NI (x86) / AES (ARM)
    AES,
    /// SHA extensions (SHA-1, SHA-256)
    SHA,
    /// SHA-512 extensions
    SHA512,
    /// Polynomial multiplication for GCM/CRC (x86 PCLMULQDQ / ARM PMULL)
    PCLMULQDQ,
    /// Hardware random number generation (RDRAND/RDSEED, ARM RNDR)
    RNG,
    /// Galois Field New Instructions (crypto, compression)
    GFNI,
    /// Vector AES (AVX-512 / AVX)
    VAES,
    /// Vector PCLMULQDQ (AVX-512 / AVX)
    VPCLMULQDQ,

    // ── Virtualization (CPU features) ────────────────────────────────────────
    /// Hardware virtualization (Intel VT-x / AMD-V / ARM VHE)
    VMX,
    /// Nested virtualization support
    NestedVirt,

    // ── AI/ML acceleration (CPU integrated) ──────────────────────────────────
    /// Intel AMX (Advanced Matrix Extensions) - Sapphire Rapids+
    AMX,
    /// ARM SME (Scalable Matrix Extension)
    SME,

    // ── Confidential computing (CPU features) ────────────────────────────────
    /// Intel SGX (Software Guard Extensions)
    SGX,
    /// AMD SEV (Secure Encrypted Virtualization)
    SEV,
    /// Intel TDX (Trust Domain Extensions)
    TDX,

    // ── Hardware video encode (iGPU: Intel QSV, AMD VCN / dGPU: NVENC, AMF) ──
    /// H.264/AVC hardware encode
    EncodeH264,
    /// H.265/HEVC hardware encode
    EncodeHEVC,
    /// AV1 hardware encode
    EncodeAV1,
    /// VP9 hardware encode
    EncodeVP9,
    /// JPEG hardware encode
    EncodeJPEG,

    // ── Hardware video decode (iGPU: Intel QSV, AMD VCN / dGPU: NVDEC, AMF) ──
    /// H.264/AVC hardware decode
    DecodeH264,
    /// H.265/HEVC hardware decode
    DecodeHEVC,
    /// AV1 hardware decode
    DecodeAV1,
    /// VP9 hardware decode
    DecodeVP9,
    /// JPEG hardware decode
    DecodeJPEG,
    /// MPEG-2 hardware decode
    DecodeMPEG2,
    /// VC-1 hardware decode
    DecodeVC1,

    // ── Video processing ─────────────────────────────────────────────────────
    /// Hardware video scaling/resize
    VideoScaling,
    /// Hardware deinterlacing
    VideoDeinterlace,
    /// Hardware color space conversion
    VideoCSC,
    /// Hardware video composition/overlay
    VideoComposition,
}

/// Discrete GPU manufacturer
#[derive(Clone, Debug, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum GpuMfg {
    #[default]
    None,
    Nvidia,
    Amd,
}

impl Display for GpuMfg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            GpuMfg::None => write!(f, "none"),
            GpuMfg::Nvidia => write!(f, "nvidia"),
            GpuMfg::Amd => write!(f, "amd"),
        }
    }
}

impl Display for CpuFeature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            // SIMD (x86)
            CpuFeature::SSE => "SSE",
            CpuFeature::SSE2 => "SSE2",
            CpuFeature::SSE3 => "SSE3",
            CpuFeature::SSSE3 => "SSSE3",
            CpuFeature::SSE4_1 => "SSE4_1",
            CpuFeature::SSE4_2 => "SSE4_2",
            CpuFeature::AVX => "AVX",
            CpuFeature::AVX2 => "AVX2",
            CpuFeature::FMA => "FMA",
            CpuFeature::F16C => "F16C",
            CpuFeature::AVX512F => "AVX512F",
            CpuFeature::AVX512VNNI => "AVX512VNNI",
            CpuFeature::AVX512BF16 => "AVX512BF16",
            CpuFeature::AVXVNNI => "AVXVNNI",
            // SIMD (ARM)
            CpuFeature::NEON => "NEON",
            CpuFeature::SVE => "SVE",
            CpuFeature::SVE2 => "SVE2",
            // Crypto
            CpuFeature::AES => "AES",
            CpuFeature::SHA => "SHA",
            CpuFeature::SHA512 => "SHA512",
            CpuFeature::PCLMULQDQ => "PCLMULQDQ",
            CpuFeature::RNG => "RNG",
            CpuFeature::GFNI => "GFNI",
            CpuFeature::VAES => "VAES",
            CpuFeature::VPCLMULQDQ => "VPCLMULQDQ",
            // Virtualization
            CpuFeature::VMX => "VMX",
            CpuFeature::NestedVirt => "NestedVirt",
            // AI/ML
            CpuFeature::AMX => "AMX",
            CpuFeature::SME => "SME",
            // Confidential computing
            CpuFeature::SGX => "SGX",
            CpuFeature::SEV => "SEV",
            CpuFeature::TDX => "TDX",
            // iGPU video encode
            CpuFeature::EncodeH264 => "EncodeH264",
            CpuFeature::EncodeHEVC => "EncodeHEVC",
            CpuFeature::EncodeAV1 => "EncodeAV1",
            CpuFeature::EncodeVP9 => "EncodeVP9",
            CpuFeature::EncodeJPEG => "EncodeJPEG",
            // iGPU video decode
            CpuFeature::DecodeH264 => "DecodeH264",
            CpuFeature::DecodeHEVC => "DecodeHEVC",
            CpuFeature::DecodeAV1 => "DecodeAV1",
            CpuFeature::DecodeVP9 => "DecodeVP9",
            CpuFeature::DecodeJPEG => "DecodeJPEG",
            CpuFeature::DecodeMPEG2 => "DecodeMPEG2",
            CpuFeature::DecodeVC1 => "DecodeVC1",
            // Video processing
            CpuFeature::VideoScaling => "VideoScaling",
            CpuFeature::VideoDeinterlace => "VideoDeinterlace",
            CpuFeature::VideoCSC => "VideoCSC",
            CpuFeature::VideoComposition => "VideoComposition",
        };
        f.write_str(s)
    }
}

impl FromStr for CpuFeature {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            // SIMD (x86)
            "SSE" => Ok(CpuFeature::SSE),
            "SSE2" => Ok(CpuFeature::SSE2),
            "SSE3" => Ok(CpuFeature::SSE3),
            "SSSE3" => Ok(CpuFeature::SSSE3),
            "SSE4_1" => Ok(CpuFeature::SSE4_1),
            "SSE4_2" => Ok(CpuFeature::SSE4_2),
            "AVX" => Ok(CpuFeature::AVX),
            "AVX2" => Ok(CpuFeature::AVX2),
            "FMA" => Ok(CpuFeature::FMA),
            "F16C" => Ok(CpuFeature::F16C),
            "AVX512F" => Ok(CpuFeature::AVX512F),
            "AVX512VNNI" => Ok(CpuFeature::AVX512VNNI),
            "AVX512BF16" => Ok(CpuFeature::AVX512BF16),
            "AVXVNNI" => Ok(CpuFeature::AVXVNNI),
            // SIMD (ARM)
            "NEON" => Ok(CpuFeature::NEON),
            "SVE" => Ok(CpuFeature::SVE),
            "SVE2" => Ok(CpuFeature::SVE2),
            // Crypto
            "AES" => Ok(CpuFeature::AES),
            "SHA" => Ok(CpuFeature::SHA),
            "SHA512" => Ok(CpuFeature::SHA512),
            "PCLMULQDQ" => Ok(CpuFeature::PCLMULQDQ),
            "RNG" => Ok(CpuFeature::RNG),
            "GFNI" => Ok(CpuFeature::GFNI),
            "VAES" => Ok(CpuFeature::VAES),
            "VPCLMULQDQ" => Ok(CpuFeature::VPCLMULQDQ),
            // Virtualization
            "VMX" => Ok(CpuFeature::VMX),
            "NestedVirt" => Ok(CpuFeature::NestedVirt),
            // AI/ML
            "AMX" => Ok(CpuFeature::AMX),
            "SME" => Ok(CpuFeature::SME),
            // Confidential computing
            "SGX" => Ok(CpuFeature::SGX),
            "SEV" => Ok(CpuFeature::SEV),
            "TDX" => Ok(CpuFeature::TDX),
            // iGPU video encode
            "EncodeH264" => Ok(CpuFeature::EncodeH264),
            "EncodeHEVC" => Ok(CpuFeature::EncodeHEVC),
            "EncodeAV1" => Ok(CpuFeature::EncodeAV1),
            "EncodeVP9" => Ok(CpuFeature::EncodeVP9),
            "EncodeJPEG" => Ok(CpuFeature::EncodeJPEG),
            // iGPU video decode
            "DecodeH264" => Ok(CpuFeature::DecodeH264),
            "DecodeHEVC" => Ok(CpuFeature::DecodeHEVC),
            "DecodeAV1" => Ok(CpuFeature::DecodeAV1),
            "DecodeVP9" => Ok(CpuFeature::DecodeVP9),
            "DecodeJPEG" => Ok(CpuFeature::DecodeJPEG),
            "DecodeMPEG2" => Ok(CpuFeature::DecodeMPEG2),
            "DecodeVC1" => Ok(CpuFeature::DecodeVC1),
            // Video processing
            "VideoScaling" => Ok(CpuFeature::VideoScaling),
            "VideoDeinterlace" => Ok(CpuFeature::VideoDeinterlace),
            "VideoCSC" => Ok(CpuFeature::VideoCSC),
            "VideoComposition" => Ok(CpuFeature::VideoComposition),
            other => Err(format!("unknown CpuFeature: {}", other)),
        }
    }
}

#[derive(FromRow, Clone, Debug)]
pub struct Region {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub company_id: u64,
    /// ISO 3166-1 alpha-2 country code of the region's location, if known
    pub country_code: Option<String>,
}

#[derive(FromRow, Clone, Debug, Default)]
/// A VM host
pub struct VmHost {
    /// Unique id of this host
    pub id: u64,
    /// The host kind (Hypervisor)
    pub kind: VmHostKind,
    /// What region / group this host is part of
    pub region_id: u64,
    /// Internal name of this host
    pub name: String,
    /// Endpoint for controlling this host
    pub ip: String,
    /// Total number of CPU cores
    pub cpu: u16,
    pub cpu_mfg: CpuMfg,
    pub cpu_arch: CpuArch,
    pub cpu_features: CommaSeparated<CpuFeature>,
    /// Total memory size in bytes
    pub memory: u64,
    /// If VM's should be provisioned on this host
    pub enabled: bool,
    /// API token used to control this host via [ip] (encrypted)
    pub api_token: EncryptedString,
    /// CPU load factor for provisioning
    pub load_cpu: f32,
    /// Memory load factor
    pub load_memory: f32,
    /// Disk load factor
    pub load_disk: f32,
    /// VLAN id assigned to all vms on the host
    pub vlan_id: Option<u64>,
    /// MTU setting for network configuration
    pub mtu: Option<u16>,
    /// SSH username for running host utilities (default: root)
    pub ssh_user: Option<String>,
    /// SSH private key for running host utilities (encrypted, PEM format)
    pub ssh_key: Option<EncryptedString>,
    /// When set, the host is being "sunset": setting this date also forces the
    /// host `enabled = false` (so it takes no new VMs), and renewals are blocked
    /// once a VM's expiry reaches this date.
    pub sunset_date: Option<DateTime<Utc>>,
    /// The marketplace node this host is backed by, when it is operator-owned
    /// hardware rather than LNVPS's. `None` for every LNVPS-owned host.
    #[sqlx(default)]
    pub marketplace_node_id: Option<u64>,
    /// Host has been decommissioned and is hidden from every listing. The row
    /// stays so historical VMs still resolve their host.
    #[sqlx(default)]
    pub deleted: bool,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct VmHostDisk {
    pub id: u64,
    pub host_id: u64,
    pub name: String,
    pub size: u64,
    pub kind: DiskType,
    pub interface: DiskInterface,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DiskType {
    #[default]
    HDD = 0,
    SSD = 1,
}

/// Unified struct containing all VM host data needed for admin purposes
#[derive(FromRow, Clone, Debug)]
pub struct AdminVmHost {
    #[sqlx(flatten)]
    pub host: VmHost,

    // Region fields with prefixed names to avoid conflicts
    pub region_id: u64,
    #[sqlx(rename = "region_name")]
    pub region_name: String,
    #[sqlx(rename = "region_enabled")]
    pub region_enabled: bool,
    #[sqlx(rename = "region_company_id")]
    pub region_company_id: u64,
    #[sqlx(rename = "region_country_code")]
    pub region_country_code: Option<String>,

    // Disk information (populated separately, not from SQL)
    #[sqlx(skip)]
    pub disks: Vec<VmHostDisk>,

    // Additional calculated data that can be populated by the database function
    pub active_vm_count: i64,
}

impl FromStr for DiskType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "hdd" => Ok(DiskType::HDD),
            "ssd" => Ok(DiskType::SSD),
            _ => Err(anyhow!("unknown disk type {}", s)),
        }
    }
}

impl Display for DiskType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskType::HDD => write!(f, "hdd"),
            DiskType::SSD => write!(f, "ssd"),
        }
    }
}

#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DiskInterface {
    #[default]
    SATA = 0,
    SCSI = 1,
    PCIe = 2,
}

impl FromStr for DiskInterface {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "sata" => Ok(DiskInterface::SATA),
            "scsi" => Ok(DiskInterface::SCSI),
            "pcie" => Ok(DiskInterface::PCIe),
            _ => Err(anyhow!("unknown disk interface {}", s)),
        }
    }
}

impl Display for DiskInterface {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskInterface::SATA => write!(f, "sata"),
            DiskInterface::SCSI => write!(f, "scsi"),
            DiskInterface::PCIe => write!(f, "pcie"),
        }
    }
}

#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum OsDistribution {
    #[default]
    Ubuntu = 0,
    Debian = 1,
    CentOS = 2,
    Fedora = 3,
    FreeBSD = 4,
    OpenSUSE = 5,
    ArchLinux = 6,
    RedHatEnterprise = 7,
    AlmaLinux = 8,
    RockyLinux = 9,
    Alpine = 10,
    NixOS = 11,
    OpenBSD = 12,
    NetBSD = 13,
    Gentoo = 14,
    VoidLinux = 15,
}

impl FromStr for OsDistribution {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "ubuntu" => Ok(OsDistribution::Ubuntu),
            "debian" => Ok(OsDistribution::Debian),
            "centos" => Ok(OsDistribution::CentOS),
            "fedora" => Ok(OsDistribution::Fedora),
            "freebsd" => Ok(OsDistribution::FreeBSD),
            "opensuse" => Ok(OsDistribution::OpenSUSE),
            "archlinux" => Ok(OsDistribution::ArchLinux),
            "redhatenterprise" => Ok(OsDistribution::RedHatEnterprise),
            "almalinux" => Ok(OsDistribution::AlmaLinux),
            "rockylinux" => Ok(OsDistribution::RockyLinux),
            "alpine" => Ok(OsDistribution::Alpine),
            "nixos" => Ok(OsDistribution::NixOS),
            "openbsd" => Ok(OsDistribution::OpenBSD),
            "netbsd" => Ok(OsDistribution::NetBSD),
            "gentoo" => Ok(OsDistribution::Gentoo),
            "voidlinux" => Ok(OsDistribution::VoidLinux),
            _ => Err(anyhow!("unknown distribution {}", s)),
        }
    }
}

impl Display for OsDistribution {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            OsDistribution::Ubuntu => write!(f, "Ubuntu"),
            OsDistribution::Debian => write!(f, "Debian"),
            OsDistribution::CentOS => write!(f, "CentOs"),
            OsDistribution::Fedora => write!(f, "Fedora"),
            OsDistribution::FreeBSD => write!(f, "FreeBSD"),
            OsDistribution::OpenSUSE => write!(f, "OpenSuse"),
            OsDistribution::ArchLinux => write!(f, "Arch Linux"),
            OsDistribution::RedHatEnterprise => write!(f, "Red Hat Enterprise"),
            OsDistribution::AlmaLinux => write!(f, "AlmaLinux"),
            OsDistribution::RockyLinux => write!(f, "Rocky Linux"),
            OsDistribution::Alpine => write!(f, "Alpine"),
            OsDistribution::NixOS => write!(f, "NixOS"),
            OsDistribution::OpenBSD => write!(f, "OpenBSD"),
            OsDistribution::NetBSD => write!(f, "NetBSD"),
            OsDistribution::Gentoo => write!(f, "Gentoo"),
            OsDistribution::VoidLinux => write!(f, "Void Linux"),
        }
    }
}

/// OS Images are templates which are used as a basis for
/// provisioning new vms
#[derive(FromRow, Clone, Debug)]
pub struct VmOsImage {
    pub id: u64,
    pub distribution: OsDistribution,
    pub flavour: String,
    pub version: String,
    pub enabled: bool,
    pub release_date: DateTime<Utc>,
    /// URL location of cloud image
    pub url: String,
    /// CPU architecture this image targets (x86_64 / arm64)
    pub cpu_arch: CpuArch,
    pub default_username: Option<String>,
    /// SHA-2 checksum (SHA-256, SHA-384, or SHA-512) for image verification
    pub sha2: Option<String>,
    /// URL to the SHA-2 checksums file (e.g., SHA512SUMS)
    pub sha2_url: Option<String>,
    /// The image encrypts its root disk on first boot and asks for the
    /// passphrase on the serial console at every boot.
    pub encrypted: bool,
}

/// Compression extensions recognised on OS image URLs. Files ending with one
/// of these are downloaded compressed and decompressed on the host before use.
pub const OS_IMAGE_COMPRESSION_EXTENSIONS: &[&str] =
    &["xz", "lzma", "zst", "zstd", "gz", "bz2", "lzo"];

impl VmOsImage {
    /// The compression algorithm (lower-case extension) if the image URL points
    /// to a compressed file (e.g. `.xz`, `.zst`, `.gz`, `.bz2`, `.lzo`).
    ///
    /// Returns `None` for uncompressed images.
    pub fn compression(&self) -> Option<String> {
        let name = self.url_filename().ok()?;
        let ext = std::path::Path::new(&name)
            .extension()?
            .to_str()?
            .to_lowercase();
        if OS_IMAGE_COMPRESSION_EXTENSIONS.contains(&ext.as_str()) {
            Some(ext)
        } else {
            None
        }
    }

    /// The filename as it will be stored on the host (original extension, and any
    /// compression extension, replaced with `.img`).
    ///
    /// Examples:
    /// - `foo.qcow2` -> `foo.img`
    /// - `foo.qcow2.xz` -> `foo.img`
    pub fn filename(&self) -> Result<String> {
        let url_name = self.url_filename()?;
        let mut name = PathBuf::from(&url_name);
        // Strip a compression extension first (e.g. foo.qcow2.xz -> foo.qcow2)
        // before replacing the remaining extension with `.img`.
        if self.compression().is_some() {
            name.set_extension("");
        }
        name.set_extension("img");
        Ok(name.to_string_lossy().to_string())
    }

    /// The original filename from the download URL, as it appears in SHASUMS files.
    pub fn url_filename(&self) -> Result<String> {
        let u: Url = self.url.parse()?;
        u.path_segments()
            .ok_or(anyhow!("Invalid URL"))?
            .next_back()
            .ok_or(anyhow!("Invalid URL"))
            .map(str::to_owned)
    }
}

impl Display for VmOsImage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} {}", self.distribution, self.version)
    }
}

#[derive(FromRow, Clone, Debug)]
pub struct Router {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub kind: RouterKind,
    pub url: String,
    pub token: EncryptedString,
}

#[derive(Debug, Clone, sqlx::Type)]
#[repr(u16)]
pub enum RouterKind {
    /// Mikrotik router (JSON-Api)
    Mikrotik = 0,
    /// A pseudo-router which allows adding virtual mac addresses to a dedicated server
    OvhAdditionalIp = 1,
    /// A Linux machine managed over SSH (BIRD/Pathvector routing, iproute2 tunnels)
    LinuxSsh = 2,
    /// A machine running `lvd`, the LNVPS VPN daemon, which configures itself.
    ///
    /// The only kind LNVPS never dials: a VPN route server lives wherever its
    /// region is, which is often behind a NAT nothing here can traverse. It
    /// asks what it should be and applies the answer, authenticating with
    /// [`Router::token`] -- the same secret that column already means, sent the
    /// other way.
    ///
    /// So the peer mutators on `TunnelRouter` are unavailable for this kind,
    /// and the desired state is published rather than pushed.
    Lvd = 3,
    /// Mock router access in tests
    MockRouter = u16::MAX,
}

/// An external DNS provider used to manage forward (A/AAAA) and/or reverse (PTR)
/// records for IP assignments. Configured per-row in the database and referenced
/// from `ip_range` (see `forward_dns_server_id` / `reverse_dns_server_id`).
#[derive(FromRow, Clone, Debug)]
pub struct DnsServer {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub kind: DnsServerKind,
    /// API base url (provider specific). May be empty for providers with a fixed endpoint.
    pub url: String,
    /// Encrypted credential token (Cloudflare: bearer token; OVH: app_key:app_secret:consumer_key)
    pub token: EncryptedString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[repr(u16)]
pub enum DnsServerKind {
    /// Cloudflare DNS (zone + record based, forward & reverse)
    Cloudflare = 0,
    /// OVH reverse DNS (per-IP PTR records, reverse only)
    Ovh = 1,
    /// Mock DNS server for tests
    MockDns = u16::MAX,
}

/// Cached tunnel inventory discovered on a router (GRE/VXLAN/WireGuard)
#[derive(FromRow, Clone, Debug)]
pub struct RouterTunnel {
    pub id: u64,
    pub router_id: u64,
    /// Tunnel interface name
    pub name: String,
    pub kind: RouterTunnelKind,
    pub local_addr: Option<String>,
    pub remote_addr: Option<String>,
    pub enabled: bool,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum RouterTunnelKind {
    Gre = 0,
    Vxlan = 1,
    /// Default for newly allocated tunnels, matching `tunnel.kind`'s database
    /// default: WireGuard is the only kind we hand out.
    #[default]
    Wireguard = 2,
}

/// A single per-tunnel traffic sample. Tunnel interface counters are the
/// canonical source of per-session traffic for route servers (BGP has none).
#[derive(FromRow, Clone, Debug)]
pub struct RouterTunnelTraffic {
    pub id: u64,
    pub router_id: u64,
    pub tunnel_name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub sampled_at: DateTime<Utc>,
}

/// Cached BGP session discovery state (no byte counters)
#[derive(FromRow, Clone, Debug)]
pub struct RouterBgpSession {
    pub id: u64,
    pub router_id: u64,
    pub name: String,
    pub peer_ip: Option<String>,
    pub peer_asn: Option<u32>,
    pub local_asn: Option<u32>,
    pub state: String,
    pub prefixes_received: Option<u64>,
    pub prefixes_sent: Option<u64>,
    pub enabled: bool,
    pub direction: RouterBgpDirection,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum RouterBgpDirection {
    #[default]
    Unknown = 0,
    Upstream = 1,
    Downstream = 2,
    Peer = 3,
}

/// Cached BGP route table entry for a router: a prefix the router
/// originates/announces, or the detected default route.
#[derive(FromRow, Clone, Debug)]
pub struct RouterBgpRoute {
    pub id: u64,
    pub router_id: u64,
    /// Destination prefix in CIDR notation
    pub prefix: String,
    /// Next hop / gateway, if any
    pub next_hop: Option<String>,
    /// Whether this entry is the router's default route
    pub is_default: bool,
    pub last_seen: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct IpRange {
    pub id: u64,
    pub cidr: String,
    pub gateway: String,
    pub enabled: bool,
    pub region_id: u64,
    pub reverse_zone_id: Option<String>,
    pub access_policy_id: Option<u64>,
    pub allocation_mode: IpRangeAllocationMode,
    /// Use all IPs in the range, including first and last
    pub use_full_range: bool,
    /// DNS server used to manage forward (A/AAAA) records for IPs in this range
    pub forward_dns_server_id: Option<u64>,
    /// DNS server used to manage reverse (PTR) records for IPs in this range
    pub reverse_dns_server_id: Option<u64>,
    /// Forward zone id (provider specific, e.g. Cloudflare zone id) for forward records
    pub forward_zone_id: Option<String>,
}

#[derive(Debug, Clone, Copy, sqlx::Type, Default)]
#[repr(u16)]
/// How ips are allocated from this range
pub enum IpRangeAllocationMode {
    /// IPs are assigned in a random order
    Random = 0,
    #[default]
    /// IPs are assigned in sequential order
    Sequential = 1,
    /// IP(v6) assignment uses SLAAC EUI-64
    SlaacEui64 = 2,
}

#[derive(FromRow, Clone, Debug)]
pub struct AccessPolicy {
    pub id: u64,
    pub name: String,
    pub kind: NetworkAccessPolicy,
    /// Router used to apply this network access policy
    pub router_id: Option<u64>,
    /// Interface name used to apply this policy
    pub interface: Option<String>,
}

/// Policy that determines how packets arrive at the VM
#[derive(Debug, Clone, Copy, sqlx::Type)]
#[repr(u16)]
pub enum NetworkAccessPolicy {
    /// ARP entries are added statically on the access router
    StaticArp = 0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u16)]
pub enum IntervalType {
    Day = 0,
    /// The default, matching every billing column's `DEFAULT 1`.
    #[default]
    Month = 1,
    Year = 2,
    /// Hourly billing. Stored in the same `SMALLINT` column, so it needs no
    /// migration. Intended to be paid from account credit.
    Hour = 3,
}

/// The kind of resource a cost record is attached to (weak/polymorphic link).
#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CostResourceType {
    /// Links to `vm_host.id`
    #[default]
    VmHost = 0,
    /// Links to `ip_range.id`
    IpRange = 1,
    /// Not tied to any internal entity — a free-form cost/subscription
    /// identified only by its user-supplied `label` (e.g. "Colo cross-connect",
    /// "Upstream transit"). `resource_id` is overloaded as the region id this
    /// cost is attributed to in the P/L report (0 = global / not
    /// region-specific, excluded from region-filtered reports).
    Generic = 2,
}

impl Display for CostResourceType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CostResourceType::VmHost => write!(f, "vm_host"),
            CostResourceType::IpRange => write!(f, "ip_range"),
            CostResourceType::Generic => write!(f, "generic"),
        }
    }
}

impl FromStr for CostResourceType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "vm_host" | "host" => Ok(CostResourceType::VmHost),
            "ip_range" => Ok(CostResourceType::IpRange),
            "generic" | "subscription" => Ok(CostResourceType::Generic),
            _ => Err(anyhow!("unknown cost resource type: {}", s)),
        }
    }
}

/// Whether a cost is a recurring charge or a one-time capital outlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CostType {
    /// Recurring cost billed every `interval_amount` `interval_type` (rent/colo,
    /// or the whole-block monthly cost for an ip_range).
    #[default]
    Recurring = 0,
    /// One-time capital investment (e.g. hardware purchase) used for break-even.
    OneTime = 1,
}

impl Display for CostType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CostType::Recurring => write!(f, "recurring"),
            CostType::OneTime => write!(f, "one_time"),
        }
    }
}

impl FromStr for CostType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "recurring" => Ok(CostType::Recurring),
            "one_time" | "onetime" | "investment" => Ok(CostType::OneTime),
            _ => Err(anyhow!("unknown cost type: {}", s)),
        }
    }
}

/// An optional cost record weakly linked to another resource by
/// `(resource_type, resource_id)`. Used to compute P/L; admin-only, never
/// exposed to end users. Costs are all in `amount` smallest currency units.
#[derive(FromRow, Clone, Debug)]
pub struct ResourceCost {
    pub id: u64,
    /// What kind of resource this cost is attached to
    pub resource_type: CostResourceType,
    /// Id of the resource within its table (weak link, no FK). For `Generic`
    /// costs (identified by `label`) this is overloaded as the region id the
    /// cost is attributed to in the P/L report (0 = global).
    pub resource_id: u64,
    /// Free-form label for costs not tied to an internal entity (required for
    /// `Generic`; optional/ignored for entity-linked costs).
    pub label: Option<String>,
    /// Recurring vs one-time capital cost
    pub cost_type: CostType,
    /// Cost amount in smallest currency units (cents for fiat, millisats for BTC).
    /// For an `ip_range` recurring cost this is the cost of the entire block
    /// (charged regardless of how many IPs are assigned).
    pub amount: u64,
    /// Currency code (e.g. USD, EUR)
    pub currency: String,
    /// Number of intervals per billing cycle (e.g. 1 for "every 1 month").
    /// NULL for one-time costs.
    pub interval_amount: Option<u64>,
    /// Interval unit (Day, Month, Year). NULL for one-time costs.
    pub interval_type: Option<IntervalType>,
    /// Date the cost starts / the one-time purchase was made.
    pub billing_start: Option<DateTime<Utc>>,
    /// Date the recurring cost stops being paid. `None` = still active/ongoing.
    /// Only counts towards P/L while now() is within `[billing_start, billing_end)`.
    pub billing_end: Option<DateTime<Utc>>,
    /// Useful life in months for a one-time (capital) cost. When set, the P/L
    /// report expenses the cost straight-line over this many months starting at
    /// `billing_start` instead of booking it all in the purchase period.
    /// `None` = expensed immediately. Ignored for recurring costs.
    pub depreciation_months: Option<u64>,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug)]
pub struct VmCostPlan {
    pub id: u64,
    pub name: String,
    pub created: DateTime<Utc>,
    /// Cost amount in smallest currency units (cents for fiat, millisats for BTC)
    pub amount: u64,
    pub currency: String,
    pub interval_amount: u64,
    pub interval_type: IntervalType,
}

/// Offers.
/// These are the same as the offers visible to customers
#[derive(FromRow, Clone, Debug, Default)]
pub struct VmTemplate {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub cpu: u16,
    pub cpu_mfg: CpuMfg,
    pub cpu_arch: CpuArch,
    pub cpu_features: CommaSeparated<CpuFeature>,
    pub memory: u64,
    pub disk_size: u64,
    pub disk_type: DiskType,
    pub disk_interface: DiskInterface,
    pub cost_plan_id: u64,
    pub region_id: u64,
    /// Number of IPv4 addresses this offer includes
    pub ip4_count: u16,
    /// Number of IPv6 addresses this offer includes
    pub ip6_count: u16,
    /// Maximum disk read IOPS (None = uncapped)
    pub disk_iops_read: Option<u32>,
    /// Maximum disk write IOPS (None = uncapped)
    pub disk_iops_write: Option<u32>,
    /// Maximum disk read throughput in MB/s (None = uncapped)
    pub disk_mbps_read: Option<u32>,
    /// Maximum disk write throughput in MB/s (None = uncapped)
    pub disk_mbps_write: Option<u32>,
    /// Maximum network bandwidth in Mbit/s (None = uncapped)
    pub network_mbps: Option<u32>,
    /// Maximum CPU usage as a fraction of allocated cores (e.g. 0.5 = 50%; None = uncapped)
    pub cpu_limit: Option<f32>,
    /// Maximum number of user firewall rules per VM (None = use global default)
    pub firewall_rule_limit: Option<u16>,
    /// Monthly **outbound** transfer quota in GB (None = unmetered).
    ///
    /// Informational: exceeding it warns the customer, it does not throttle or
    /// suspend. Inbound traffic is not counted against it.
    pub transfer_gb: Option<u32>,
}

/// A custom pricing template, used for billing calculation of a specific VM
/// This mostly just stores the number of resources assigned and the specific pricing used
#[derive(FromRow, Clone, Debug, Default)]
pub struct VmCustomTemplate {
    pub id: u64,
    pub cpu: u16,
    pub memory: u64,
    pub disk_size: u64,
    pub disk_type: DiskType,
    pub disk_interface: DiskInterface,
    pub pricing_id: u64,
    /// Number of IPv4 addresses ordered
    pub ip4_count: u16,
    /// Number of IPv6 addresses ordered
    pub ip6_count: u16,
    pub cpu_mfg: CpuMfg,
    pub cpu_arch: CpuArch,
    pub cpu_features: CommaSeparated<CpuFeature>,
    /// Maximum disk read IOPS (None = uncapped)
    pub disk_iops_read: Option<u32>,
    /// Maximum disk write IOPS (None = uncapped)
    pub disk_iops_write: Option<u32>,
    /// Maximum disk read throughput in MB/s (None = uncapped)
    pub disk_mbps_read: Option<u32>,
    /// Maximum disk write throughput in MB/s (None = uncapped)
    pub disk_mbps_write: Option<u32>,
    /// Maximum network bandwidth in Mbit/s (None = uncapped)
    pub network_mbps: Option<u32>,
    /// Maximum CPU usage as a fraction of allocated cores (e.g. 0.5 = 50%; None = uncapped)
    pub cpu_limit: Option<f32>,
    /// Maximum number of user firewall rules per VM (None = use global default)
    pub firewall_rule_limit: Option<u16>,
    /// Monthly **outbound** transfer quota in GB (None = unmetered)
    pub transfer_gb: Option<u32>,
}

/// Custom pricing template, usually 1 per region
#[derive(FromRow, Clone, Debug, Default)]
pub struct VmCustomPricing {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub region_id: u64,
    pub currency: String,
    /// Every rate on this model (and on its disk rows) is in `1/rate_scale` of
    /// the currency's smallest unit. `1` is plain cents/millisats; a larger
    /// scale lets a short billing interval carry a fraction of a cent. `0` is
    /// read as `1`.
    pub rate_scale: u64,
    pub cpu_mfg: CpuMfg,
    pub cpu_arch: CpuArch,
    pub cpu_features: CommaSeparated<CpuFeature>,
    /// Cost per CPU core per billing interval, in `1/rate_scale` smallest currency units
    pub cpu_cost: u64,
    /// Cost per GB ram per billing interval, in `1/rate_scale` smallest currency units
    pub memory_cost: u64,
    /// Cost per IPv4 address per billing interval, in `1/rate_scale` smallest currency units
    pub ip4_cost: u64,
    /// Cost per IPv6 address per billing interval, in `1/rate_scale` smallest currency units
    pub ip6_cost: u64,
    /// Minimum CPU cores allowed
    pub min_cpu: u16,
    /// Maximum CPU cores allowed
    pub max_cpu: u16,
    /// Minimum memory in bytes
    pub min_memory: u64,
    /// Maximum memory in bytes
    pub max_memory: u64,
    /// Minimum IPv4 addresses allowed
    pub min_ip4: u16,
    /// Maximum IPv4 addresses allowed
    pub max_ip4: u16,
    /// Minimum IPv6 addresses allowed
    pub min_ip6: u16,
    /// Maximum IPv6 addresses allowed
    pub max_ip6: u16,
    /// Maximum disk read IOPS (None = uncapped)
    pub disk_iops_read: Option<u32>,
    /// Maximum disk write IOPS (None = uncapped)
    pub disk_iops_write: Option<u32>,
    /// Maximum disk read throughput in MB/s (None = uncapped)
    pub disk_mbps_read: Option<u32>,
    /// Maximum disk write throughput in MB/s (None = uncapped)
    pub disk_mbps_write: Option<u32>,
    /// Maximum network bandwidth in Mbit/s (None = uncapped)
    pub network_mbps: Option<u32>,
    /// Maximum CPU usage as a fraction of allocated cores (e.g. 0.5 = 50%; None = uncapped)
    pub cpu_limit: Option<f32>,
    /// Monthly **outbound** transfer quota in GB granted to VMs built on this
    /// plan (None = unmetered)
    pub transfer_gb: Option<u32>,
    pub min_transfer_gb: u32,
    pub max_transfer_gb: u32,
    pub transfer_cost_per_tb: u64,
    pub min_network_mbps: u32,
    pub max_network_mbps: u32,
    pub network_cost_per_gbps: u64,
    /// Billing interval of VMs built from this model, e.g. `1` `Month`. Every
    /// rate on the model is the price for one such interval.
    pub interval_amount: u64,
    pub interval_type: IntervalType,
}

/// Pricing per GB on a disk type (SSD/HDD)
#[derive(FromRow, Clone, Debug, Default)]
pub struct VmCustomPricingDisk {
    pub id: u64,
    pub pricing_id: u64,
    pub kind: DiskType,
    pub interface: DiskInterface,
    /// Cost per GB per billing interval, in `1/rate_scale` smallest currency
    /// units of the parent [`VmCustomPricing`]
    pub cost: u64,
    /// Minimum disk size in bytes for this disk type/interface
    pub min_disk_size: u64,
    /// Maximum disk size in bytes for this disk type/interface
    pub max_disk_size: u64,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct Vm {
    /// Unique VM ID (Same in proxmox)
    pub id: u64,
    /// The host this VM is on
    pub host_id: u64,
    /// The user that owns this VM
    pub user_id: u64,
    /// The base image of this VM
    pub image_id: u64,
    /// The base image of this VM [VmTemplate]
    pub template_id: Option<u64>,
    /// Custom pricing specification used for this vm [VmCustomTemplate]
    pub custom_template_id: Option<u64>,
    /// The subscription line item managing billing for this VM (mirrors ip_range_subscription pattern)
    pub subscription_line_item_id: u64,
    /// Users ssh-key assigned to this VM (None once the VM is deleted)
    pub ssh_key_id: Option<u64>,
    pub user_data: Option<EncryptedString>,
    /// This VM once had a script that was erased, so its host may still hold a copy.
    pub user_data_cleared: bool,
    /// The [VmHostDisk] this VM is on
    pub disk_id: u64,
    /// Network MAC address
    pub mac_address: String,
    /// SSH host keys captured from the guest after boot, as `ssh-keyscan`
    /// lines. `None` until a capture succeeds.
    pub ssh_host_keys: Option<String>,
    /// Is the VM deleted
    pub deleted: bool,
    /// Referral code (recorded during ordering)
    pub ref_code: Option<String>,
    /// Whether the VM is disabled by admin
    pub disabled: bool,
    /// Default inbound firewall policy (None = inherit host default / accept)
    pub fw_policy_in: Option<VmFirewallPolicy>,
    /// Default outbound firewall policy (None = inherit host default / accept)
    pub fw_policy_out: Option<VmFirewallPolicy>,
    /// Free-form admin-only notes about this VM (not exposed to the customer)
    pub admin_notes: Option<String>,
    pub desired_running: bool,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct VmIpAssignment {
    /// Unique id of this assignment
    pub id: u64,
    /// VM id this IP is assigned to
    pub vm_id: u64,
    /// IP range id
    pub ip_range_id: u64,
    /// The IP address (v4/v6)
    pub ip: String,
    /// If this record was freed
    pub deleted: bool,
    /// External ID pointing to a static arp entry on the router
    pub arp_ref: Option<String>,
    /// Forward DNS FQDN
    pub dns_forward: Option<String>,
    /// External ID pointing to the forward DNS entry for this IP
    pub dns_forward_ref: Option<String>,
    /// Reverse DNS FQDN
    pub dns_reverse: Option<String>,
    /// External ID pointing to the reverse DNS entry for this IP
    pub dns_reverse_ref: Option<String>,
}

#[derive(FromRow, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmExtraAllowedIp {
    pub id: u64,
    pub vm_id: u64,
    pub ip: String,
    pub comment: String,
    pub created: DateTime<Utc>,
}

impl Display for VmIpAssignment {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.ip)
    }
}

/// Direction a firewall rule applies to
#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum VmFirewallDirection {
    /// Traffic arriving at the VM
    #[default]
    Inbound = 0,
    /// Traffic leaving the VM
    Outbound = 1,
}

/// Protocol a firewall rule matches
#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum VmFirewallProtocol {
    /// Match any protocol
    #[default]
    Any = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
}

/// Action taken when a firewall rule matches
#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum VmFirewallRuleAction {
    /// Silently drop the packet
    Drop = 0,
    /// Accept the packet
    #[default]
    Accept = 1,
    /// Reject the packet (drop and send an ICMP/TCP-RST rejection)
    Reject = 2,
}

/// Default policy applied to traffic in a given direction when no rule matches
#[derive(Debug, Clone, Copy, sqlx::Type, PartialEq, Eq, Default)]
#[repr(u16)]
pub enum VmFirewallPolicy {
    /// Accept the packet (allow-all default; current behaviour)
    #[default]
    Accept = 0,
    /// Silently drop the packet
    Drop = 1,
    /// Reject the packet (drop and send an ICMP/TCP-RST rejection)
    Reject = 2,
}

/// A user-configurable per-VM firewall rule (#36)
#[derive(FromRow, Clone, Debug, Default)]
pub struct VmFirewallRule {
    /// Unique id of this rule
    pub id: u64,
    /// VM this rule applies to
    pub vm_id: u64,
    /// Evaluation order; lower priority is evaluated first
    pub priority: u16,
    /// Direction this rule applies to
    pub direction: VmFirewallDirection,
    /// Protocol matched by this rule
    pub protocol: VmFirewallProtocol,
    /// Action taken when the rule matches
    pub action: VmFirewallRuleAction,
    /// Optional source CIDR (None = any)
    pub src_cidr: Option<String>,
    /// Optional inclusive destination port range start (None = any)
    pub dst_port_start: Option<u32>,
    /// Optional inclusive destination port range end (None = any)
    pub dst_port_end: Option<u32>,
    /// Whether this rule is active
    pub enabled: bool,
    /// When this rule was created
    pub created: DateTime<Utc>,
    /// When this rule was last updated
    pub updated: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct Referral {
    /// Unique id of this referral entry
    pub id: u64,
    /// The user that owns this referral
    pub user_id: u64,
    /// The auto-generated referral code (base63, 8 characters)
    pub code: String,
    /// Payout target address. Its type is determined by `mode`: a Lightning
    /// address for `LightningAddress`, an on-chain Bitcoin address for
    /// `OnChain`. `None` for modes that need no address (e.g. `Nwc`, which
    /// pays via the user's saved NWC connection).
    pub address: Option<String>,
    /// How the referrer is paid their commission.
    pub mode: ReferralPayoutMode,
    /// When this referral entry was created
    pub created: DateTime<Utc>,
    /// Optional per-referrer commission override, as a whole percentage of a
    /// referred VM's first payment. `None` falls back to the referred VM's
    /// `company.referral_rate` default.
    #[sqlx(default)]
    pub referral_rate: Option<f32>,
    /// Optional user-chosen minimum accrued commission (in **satoshis**) before
    /// an automated payout is made to this referrer. Lets referrers — on-chain
    /// ones in particular — avoid many tiny payouts by batching up to a larger
    /// amount. When set it must be at least the system minimum; the effective
    /// threshold used at payout time is `max(system_minimum, payout_threshold)`.
    /// `None` uses the system minimum. The threshold is judged on the
    /// referrer's whole outstanding commission valued in millisats — BTC plus
    /// every fiat balance at the current rate — not on each currency alone.
    #[sqlx(default)]
    pub payout_threshold: Option<u64>,
    #[sqlx(default)]
    pub auto_payout_approved: bool,
}

/// One payout against a referrer's accrued commission.
///
/// A payout has two sides. The **settled** side (`amount`, `fee`, `currency`) is
/// what the payout discharges against the earned balance; commission is earned
/// per currency and nets in the currency it was earned in, whatever was
/// actually transferred. The **sent** side (`sent_amount`, `sent_fee`,
/// `sent_currency`) is what left the wallet. `rate` ties the two together.
///
/// The two sides are equal, and `rate` is 1, for a payout that needed no
/// conversion — which is every payout the automated engine makes today.
#[derive(FromRow, Clone, Debug)]
pub struct ReferralPayout {
    /// Unique id of this payout record
    pub id: u64,
    /// The referral this payout belongs to
    pub referral_id: u64,
    /// Settled amount in the smallest unit of `currency`: what this payout takes
    /// off the earned balance.
    pub amount: u64,
    /// Network/routing fee charged to the referrer, in the same smallest
    /// currency unit as `amount`. The referrer bears the fee: it is debited from
    /// their balance together with `amount` when computing what remains owed, so
    /// a fee-induced deficit is recovered from future commission.
    ///
    /// The fee is incurred on the sent side and recorded there verbatim as
    /// `sent_fee`; this is the same cost carried into the currency the balance
    /// nets in, so it can be subtracted without converting at read time.
    #[sqlx(default)]
    pub fee: u64,
    /// Currency this payout settles against — the currency the commission was
    /// earned in.
    pub currency: String,
    /// Amount that actually left the wallet, in the smallest unit of
    /// `sent_currency`.
    #[sqlx(default)]
    pub sent_amount: u64,
    /// Network/routing fee as the network charged it, in the smallest unit of
    /// `sent_currency`.
    #[sqlx(default)]
    pub sent_fee: u64,
    /// Currency that actually left the wallet.
    #[sqlx(default)]
    pub sent_currency: String,
    /// Settled-currency standard units per one sent-currency standard unit, so a
    /// EUR commission sent as BTC carries the EUR/BTC price. 1 when the two
    /// currencies are the same.
    ///
    /// Stored rather than re-derived so an audit does not depend on a historical
    /// price feed still being reachable and still agreeing with itself.
    #[sqlx(default)]
    pub rate: f32,
    /// When `rate` was quoted. `None` when no conversion happened: a rate of 1
    /// with no timestamp is an identity, not a quote that came back as 1.
    #[sqlx(default)]
    pub rate_collected: Option<DateTime<Utc>>,
    /// When this payout record was created
    pub created: DateTime<Utc>,
    /// Whether this payout has been completed
    pub is_paid: bool,
    /// How the payout was made, recorded for reference so `output` can be
    /// interpreted without joining to the referral.
    #[sqlx(default)]
    pub mode: ReferralPayoutMode,
    /// The payout's output reference: a BOLT11 invoice for a Lightning payout,
    /// or the on-chain outpoint (`"{txid}:{vout}"`) for an on-chain payout.
    ///
    /// On-chain payouts batch every eligible referrer into a single send-many
    /// transaction, so their outpoints share the `txid` but each carries the
    /// distinct `vout` of the output paying that referrer.
    #[sqlx(default)]
    pub output: Option<String>,
    /// Preimage revealed when a Lightning invoice was paid (32 bytes, SHA256).
    pub pre_image: Option<Vec<u8>>,
}

impl ReferralPayout {
    /// Mirror the settled side onto the sent side, for a payout that transferred
    /// exactly the currency it discharges.
    ///
    /// `rate_collected` stays `None`: no rate was quoted, so there is no moment
    /// to record.
    pub fn unconverted(mut self) -> Self {
        self.sent_amount = self.amount;
        self.sent_fee = self.fee;
        self.sent_currency = self.currency.clone();
        self.rate = 1.0;
        self.rate_collected = None;
        self
    }
}

impl Default for ReferralPayout {
    /// `rate` defaults to 1, not 0: an unconverted payout is the common case, and
    /// a zero rate would make the two sides irreconcilable.
    fn default() -> Self {
        Self {
            id: 0,
            referral_id: 0,
            amount: 0,
            fee: 0,
            currency: String::new(),
            sent_amount: 0,
            sent_fee: 0,
            sent_currency: String::new(),
            rate: 1.0,
            rate_collected: None,
            created: DateTime::<Utc>::default(),
            is_paid: false,
            mode: ReferralPayoutMode::default(),
            output: None,
            pre_image: None,
        }
    }
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct ReferralCostUsage {
    pub vm_id: u64,
    #[sqlx(default)]
    pub user_id: u64,
    pub ref_code: String,
    pub created: DateTime<Utc>,
    pub amount: u64,
    #[sqlx(default)]
    pub refunded: u64,
    pub currency: String,
    pub rate: f32,
    pub base_currency: String,
    /// Effective commission rate applied to this referred VM's first payment, as
    /// a whole percentage: the referrer's override if set, else the referred
    /// VM's `company.referral_rate` default.
    #[sqlx(default)]
    pub effective_rate: f32,
}

impl ReferralCostUsage {
    /// Commission earned on this referral: `(amount - refunded) * effective_rate%`, floored,
    /// in the same smallest-currency unit as `amount`.
    pub fn commission(&self) -> u64 {
        let net = self.amount.saturating_sub(self.refunded);
        ((net as f64) * (self.effective_rate as f64 / 100.0)).floor() as u64
    }
}

/// A discount that can be applied to an order.
///
/// Eligibility and effect both live in [`Self::rule`], a CEL expression
/// evaluated by `lnvps_api_common::discount`. Only the integrity guards —
/// validity window and usage limits — are columns, because they need atomic
/// enforcement at redemption time and cannot be counted inside a
/// side-effect-free expression.
#[derive(FromRow, Clone, Debug, Default)]
pub struct Discount {
    /// Unique id of this discount
    pub id: u64,
    /// The company whose orders this discount applies to
    pub company_id: u64,
    /// The code a customer enters. `None` is reserved for phase 2 automatic
    /// discounts, which apply without a code.
    pub code: Option<String>,
    /// Admin-facing label, e.g. "Black Friday 2026"
    pub name: String,
    /// CEL expression returning a decision map, e.g. `{'percent': 10}`
    pub rule: String,
    /// Start of the validity window
    pub valid_from: DateTime<Utc>,
    /// End of the validity window; `None` means no end date
    pub valid_to: Option<DateTime<Utc>>,
    /// Total redemptions allowed across all users; `None` is unlimited
    pub usage_limit: Option<u64>,
    /// Redemptions so far, incremented atomically when a discounted payment
    /// settles
    pub used_count: u64,
    /// Redemptions allowed per user; `None` is unlimited
    pub per_user_limit: Option<u64>,
    /// Kill switch: an inactive discount is never a candidate
    pub active: bool,
    /// When this discount was created
    pub created: DateTime<Utc>,
}

impl Discount {
    /// True when `now` falls inside the validity window.
    pub fn in_window(&self, now: DateTime<Utc>) -> bool {
        now >= self.valid_from && self.valid_to.is_none_or(|end| now < end)
    }

    /// True when the global usage limit still has room.
    ///
    /// Checked when a discount is *quoted*. Settlement increments the count
    /// unconditionally (a customer who has paid a discounted invoice must be
    /// honoured), so the count can end up at or past the limit — at which
    /// point this refuses every further quote.
    pub fn has_remaining_uses(&self) -> bool {
        self.usage_limit.is_none_or(|limit| self.used_count < limit)
    }

    /// True when this discount is a candidate for an order priced at `now`:
    /// active, inside its window, and not exhausted.
    pub fn is_available(&self, now: DateTime<Utc>) -> bool {
        self.active && self.in_window(now) && self.has_remaining_uses()
    }
}

/// One discount applied to a payment.
///
/// Written unsettled when the discounted invoice is created, and settled when
/// the payment is paid. Only settled rows consume limits or count towards what
/// a campaign has cost, so an invoice that is never paid burns no stock.
#[derive(FromRow, Clone, Debug, Default)]
pub struct DiscountRedemption {
    /// Unique id of this redemption
    pub id: u64,
    /// The discount that was applied
    pub discount_id: u64,
    /// The user the discount was applied for
    pub user_id: u64,
    /// Payment hash of the payment the discount was applied to
    pub subscription_payment_id: Vec<u8>,
    /// What the customer saved, in minor units of [`Self::currency`]
    pub amount_off: u64,
    /// ISO currency code of [`Self::amount_off`]
    pub currency: String,
    /// False until the payment settles
    pub settled: bool,
    /// When the discounted invoice was created
    pub created: DateTime<Utc>,
    /// When the payment settled, if it has
    pub settled_at: Option<DateTime<Utc>>,
}

/// A redemption joined with the code of the discount it used.
///
/// Payment-first admin surfaces (a VM's payment history, a subscription's
/// payments) need the code alongside the amount taken off, and fetching the
/// discount row per payment would be an N+1.
#[derive(FromRow, Clone, Debug, Default)]
pub struct DiscountRedemptionWithCode {
    #[sqlx(flatten)]
    pub redemption: DiscountRedemption,
    /// The discount's code. `None` for a code-less (automatic) discount.
    pub discount_code: Option<String>,
}

/// A user's account credit balance. `balance` equals the sum of the user's
/// [`AccountCreditEvent`] amounts.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AccountCredit {
    pub user_id: u64,
    /// Minor units of `currency` (msat for BTC).
    pub balance: u64,
    pub currency: String,
    pub auto_apply: bool,
    pub updated: DateTime<Utc>,
}

/// One row of the append-only account credit ledger. `amount` is signed:
/// `topup` and `refund` are positive, `spend` is negative, `admin` is either.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AccountCreditEvent {
    pub id: u64,
    pub user_id: u64,
    pub kind: String,
    pub amount: i64,
    pub currency: String,
    pub subscription_payment_id: Option<Vec<u8>>,
    pub note: Option<String>,
    pub created: DateTime<Utc>,
}

/// Credit held against an order. Unsettled rows that have not expired are a
/// reservation against the balance; settling moves the balance.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AccountCreditDebit {
    pub id: u64,
    pub user_id: u64,
    pub subscription_payment_id: Option<Vec<u8>>,
    /// Minor units of `currency`, the balance currency.
    pub amount: u64,
    pub currency: String,
    /// The same value in the payment's currency.
    pub payment_amount: u64,
    pub settled: bool,
    pub expires: DateTime<Utc>,
    pub created: DateTime<Utc>,
    pub settled_at: Option<DateTime<Utc>>,
}

impl AccountCreditDebit {
    pub fn clamp_to(&mut self, available: u64) {
        if self.amount <= available {
            return;
        }
        self.payment_amount = if self.amount == 0 {
            0
        } else {
            (self.payment_amount as u128 * available as u128 / self.amount as u128) as u64
        };
        self.amount = available;
    }
}

/// A top-up invoice. A top-up is not a `subscription_payment`: it does not
/// belong to a subscription, it does not extend anything, and it must never
/// appear in referral commission or the VM payment history. It lives in its
/// own table so the Lightning listener can tell the two apart.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AccountCreditTopup {
    pub id: u64,
    pub user_id: u64,
    /// Minor units of `currency` (msat for BTC) the customer paid.
    pub amount: u64,
    pub currency: String,
    pub payment_method: PaymentMethod,
    /// BOLT11 payment hash of a Lightning top-up. Random for on-chain and
    /// FixedFloat top-ups, which have no invoice.
    pub invoice_hash: Vec<u8>,
    /// The BOLT11 invoice (Lightning), the receive address (on-chain) or the
    /// swap order JSON (FixedFloat).
    pub external_data: String,
    /// Outpoint (`{txid}:{vout}`) of the deposit once seen on chain.
    pub external_id: Option<String>,
    pub is_paid: bool,
    pub paid_at: Option<DateTime<Utc>>,
    pub created: DateTime<Utc>,
    /// Currency of the balance the top-up was credited to, set when it settles.
    pub credit_currency: Option<String>,
    /// Minor units of `credit_currency` credited, set when it settles.
    pub credit_amount: Option<u64>,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum OnchainAddressOwnerStatus {
    #[default]
    Open = 0,
    Credited = 1,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct OnchainAddressOwner {
    pub id: u64,
    pub address: EncryptedString,
    pub address_hash: Vec<u8>,
    pub user_id: u64,
    pub subscription_id: Option<u64>,
    pub payment_id: Option<Vec<u8>>,
    pub vm_id: Option<u64>,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub currency: Option<String>,
    pub amount: Option<u64>,
    pub status: OnchainAddressOwnerStatus,
    pub credited_outpoint: Option<String>,
    pub notified_outpoint: Option<String>,
    pub payment_method: PaymentMethod,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct ScrupleAddress {
    pub id: u64,
    pub company_id: u64,
    pub derivation_index: u32,
    pub address: String,
    pub created: DateTime<Utc>,
    pub reference: Vec<u8>,
    pub user_id: Option<u64>,
    pub price_msat: Option<u64>,
    pub quoted_grains: Option<u64>,
    pub quote_expires: Option<DateTime<Utc>>,
}

pub const SCRUPLE_GAP_LIMIT: u32 = 20;
const SCRUPLE_UNQUOTED_HOLD: TimeDelta = TimeDelta::days(1);

#[derive(FromRow, Clone, Debug, Default)]
pub struct ScrupleWallet {
    pub company_id: u64,
    pub seed: EncryptedString,
    pub next_index: u32,
    pub paid_index: u32,
    pub created: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct ScrupleSlot {
    pub id: u64,
    pub derivation_index: u32,
    pub address: String,
    pub reference: Vec<u8>,
    pub created: DateTime<Utc>,
    pub quote_expires: Option<DateTime<Utc>>,
    pub paid: bool,
    pub deposited: bool,
}

impl ScrupleSlot {
    fn released(&self) -> DateTime<Utc> {
        self.quote_expires
            .unwrap_or(self.created + SCRUPLE_UNQUOTED_HOLD)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ScrupleChoice<'a> {
    New(u32),
    Reuse(&'a ScrupleSlot),
}

impl ScrupleWallet {
    pub fn choices<'a>(
        &self,
        slots: &'a [ScrupleSlot],
        now: DateTime<Utc>,
    ) -> Vec<ScrupleChoice<'a>> {
        let by_index: BTreeMap<u32, &ScrupleSlot> =
            slots.iter().map(|s| (s.derivation_index, s)).collect();
        let mut start = self.paid_index;
        for (&i, slot) in by_index.range(self.paid_index..) {
            if slot.paid && i < start.saturating_add(SCRUPLE_GAP_LIMIT) {
                start = i.saturating_add(1);
            }
        }
        let window = start..start.saturating_add(SCRUPLE_GAP_LIMIT);
        let mut expired: Vec<&ScrupleSlot> = by_index
            .range(window.clone())
            .map(|(_, s)| *s)
            .filter(|s| !s.deposited && s.released() < now)
            .collect();
        expired.sort_by_key(|s| s.released());
        window
            .filter(|i| !by_index.contains_key(i))
            .map(ScrupleChoice::New)
            .chain(expired.into_iter().map(ScrupleChoice::Reuse))
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct ScrupleQuote {
    pub user_id: u64,
    pub price_msat: u64,
    pub grains: u64,
    pub expires: DateTime<Utc>,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum ScrupleDepositStatus {
    #[default]
    Detected = 0,
    Settled = 1,
    Reverted = 2,
    Ignored = 3,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct ScrupleDeposit {
    pub id: u64,
    pub scruple_address_id: u64,
    pub txid: String,
    pub vout: u32,
    pub grains: u64,
    pub value_msat: u64,
    pub status: ScrupleDepositStatus,
    pub created: DateTime<Utc>,
    pub settled: Option<DateTime<Utc>>,
    #[sqlx(default)]
    pub address: String,
    #[sqlx(default)]
    pub user_id: Option<u64>,
    #[sqlx(default)]
    pub reference: Option<Vec<u8>>,
}

impl ScrupleDeposit {
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
}

pub fn onchain_address_hash(address: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(address.as_bytes()).to_vec()
}

fn json_string_field(data: &EncryptedString, field: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(data.as_str())
        .ok()?
        .get(field)?
        .as_str()
        .map(str::to_string)
}

impl SubscriptionPayment {
    pub fn is_collecting(&self) -> bool {
        !self.is_paid && self.status == PaymentStatus::Collecting
    }

    pub fn onchain_receive_address(&self) -> Option<String> {
        match self.payment_method {
            PaymentMethod::OnChain => Some(self.external_data.as_str().to_string()),
            PaymentMethod::FixedFloat => json_string_field(&self.external_data, "receive_address"),
            PaymentMethod::Scruple => json_string_field(&self.external_data, "address"),
            _ => None,
        }
        .filter(|a| !a.is_empty())
    }
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct SwapOrderClient {
    pub id: u64,
    pub user_id: u64,
    pub order_id: String,
    pub payment_id: Vec<u8>,
    pub coin: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub accept_language: Option<String>,
    pub created: DateTime<Utc>,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum AbuseCaseKind {
    #[default]
    Abuse = 0,
    IllegalContent = 1,
    CopyrightCa = 2,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum AbuseActionKind {
    #[default]
    Forwarded = 0,
    Restricted = 1,
    Suspended = 2,
    Terminated = 3,
    Reinstated = 4,
    NoAction = 5,
}

impl AbuseActionKind {
    pub fn disables_service(self) -> bool {
        matches!(self, Self::Suspended | Self::Terminated)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded the report to you",
            Self::Restricted => "restricted part of your service",
            Self::Suspended => "suspended your service",
            Self::Terminated => "terminated your service",
            Self::Reinstated => "restored your service",
            Self::NoAction => "taken no action",
        }
    }
}

#[derive(Type, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum AbuseChallengeOutcome {
    Upheld = 0,
    Reversed = 1,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct AbuseCase {
    pub id: u64,
    pub vm_id: Option<u64>,
    pub user_id: Option<u64>,
    pub kind: AbuseCaseKind,
    pub reported_ip: Option<String>,
    pub incident_at: Option<DateTime<Utc>>,
    pub reporter_email: Option<String>,
    pub summary: String,
    pub proceedings_started: bool,
    pub created: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct AbuseAction {
    pub id: u64,
    pub case_id: u64,
    pub kind: AbuseActionKind,
    pub reason: String,
    pub facts: String,
    pub legal_basis: Option<String>,
    pub followed_report: bool,
    pub notice_withheld: Option<String>,
    pub notified_at: Option<DateTime<Utc>>,
    pub admin_user_id: u64,
    pub created: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug)]
pub struct AbuseChallenge {
    pub id: u64,
    pub case_id: u64,
    pub action_id: u64,
    pub message: String,
    pub received_at: DateTime<Utc>,
    pub outcome: Option<AbuseChallengeOutcome>,
    pub response: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<u64>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct SanctionsList {
    pub id: u64,
    pub source: String,
    pub version: String,
    pub sha256: String,
    pub entry_count: u32,
    pub entries: Vec<u8>,
    pub fetched: DateTime<Utc>,
    pub checked: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, Default, Serialize)]
pub struct SanctionsListInfo {
    pub id: u64,
    pub source: String,
    pub version: String,
    pub sha256: String,
    pub entry_count: u32,
    pub fetched: DateTime<Utc>,
    pub checked: DateTime<Utc>,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum SanctionsSubject {
    #[default]
    User = 0,
    Payment = 1,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum SanctionsField {
    #[default]
    Name = 0,
    Email = 1,
    Entity = 3,
    Address = 4,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum SanctionsMatchStatus {
    #[default]
    Review = 0,
    Held = 1,
    Cleared = 2,
    Confirmed = 3,
}

impl SanctionsMatchStatus {
    pub fn is_open(self) -> bool {
        matches!(self, Self::Review | Self::Held)
    }

    pub fn blocks(self) -> bool {
        matches!(self, Self::Held | Self::Confirmed)
    }
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct SanctionsMatch {
    pub id: u64,
    pub created: DateTime<Utc>,
    pub subject: SanctionsSubject,
    pub user_id: Option<u64>,
    pub payment_ref: Option<String>,
    pub field: SanctionsField,
    pub subject_value: EncryptedString,
    pub subject_hash: Vec<u8>,
    pub list_id: Option<u64>,
    pub list_source: String,
    pub list_version: String,
    pub list_fetched: Option<DateTime<Utc>>,
    pub entry_id: String,
    pub entry_name: String,
    pub score: f32,
    pub status: SanctionsMatchStatus,
    pub resolved_by: Option<u64>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolution_reason: Option<String>,
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum ScreeningMode {
    #[default]
    Screened = 0,
    Delegated = 1,
    Unscreened = 2,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct PaymentScreening {
    pub id: u64,
    pub payment_ref: String,
    pub payment_id: Option<Vec<u8>>,
    pub user_id: Option<u64>,
    pub payment_method: PaymentMethod,
    pub mode: ScreeningMode,
    pub provider: String,
    pub result: Option<String>,
    pub held: bool,
    pub sources: Option<String>,
    pub address: Option<EncryptedString>,
    pub amount_msat: Option<u64>,
    pub created: DateTime<Utc>,
    pub released_at: Option<DateTime<Utc>>,
}

impl PaymentScreening {
    pub fn is_held(&self) -> bool {
        self.held && self.released_at.is_none()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SanctionsMatchFilter {
    pub subject: Option<SanctionsSubject>,
    pub status: Option<SanctionsMatchStatus>,
    pub open: Option<bool>,
    pub user_id: Option<u64>,
    pub payment_ref: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PaymentScreeningFilter {
    pub payment_id: Option<Vec<u8>>,
    pub user_id: Option<u64>,
    pub held: Option<bool>,
}

/// How an outbound payout reaches its recipient. Stored as a small integer; new
/// methods are added as new variants (append-only to preserve values).
///
/// Shared by referral commission and marketplace operator revenue share: both
/// pay a user out of an accrued balance, so they use one set of rails and stay
/// reconcilable by the same reporting.
#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum PayoutMode {
    /// Pay to the recipient's Lightning address (LNURL-pay).
    #[default]
    LightningAddress = 0,
    /// Pay via the recipient's Nostr Wallet Connect (NWC) connection.
    Nwc = 1,
    /// Credit the recipient's account balance (not yet implemented).
    AccountCredit = 2,
    /// Pay to the recipient's on-chain Bitcoin address. Eligible recipients are
    /// batched into a single send-many transaction.
    OnChain = 3,
}

/// The payout rails, under their original referral-specific name.
pub type ReferralPayoutMode = PayoutMode;

/// Where a marketplace node sits in its approval lifecycle.
///
/// Stored as a small integer; append-only to preserve values.
#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum MarketplaceNodeStatus {
    /// Registered by its operator, awaiting admin review. Takes no VMs.
    #[default]
    Pending = 0,
    /// Approved and eligible for placement, subject to the usual health,
    /// attestation and capacity checks.
    Approved = 1,
    /// Blocked by an admin. Takes no new VMs; existing VMs are left alone so
    /// suspension is not itself a customer outage.
    Suspended = 2,
    /// Being offboarded: takes no new VMs and its existing VMs are being
    /// expired or moved, after which the node can be removed.
    Draining = 3,
}

impl Display for MarketplaceNodeStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MarketplaceNodeStatus::Pending => "pending",
            MarketplaceNodeStatus::Approved => "approved",
            MarketplaceNodeStatus::Suspended => "suspended",
            MarketplaceNodeStatus::Draining => "draining",
        })
    }
}

impl FromStr for MarketplaceNodeStatus {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "pending" => Ok(MarketplaceNodeStatus::Pending),
            "approved" => Ok(MarketplaceNodeStatus::Approved),
            "suspended" => Ok(MarketplaceNodeStatus::Suspended),
            "draining" => Ok(MarketplaceNodeStatus::Draining),
            other => anyhow::bail!("Invalid marketplace node status: {}", other),
        }
    }
}

impl MarketplaceNodeStatus {
    /// Whether a node in this state may receive new VMs.
    ///
    /// This is the only state check placement should make, so that adding a
    /// state cannot accidentally become "eligible" by default.
    pub fn accepts_placement(&self) -> bool {
        matches!(self, MarketplaceNodeStatus::Approved)
    }
}

/// How much LNVPS trusts an operator's node.
///
/// This gates *placement policy* — which workloads may land there, capacity
/// caps, and which upgrade ring the node is in. It is **not** the
/// confidentiality control: guest confidentiality is enforced by memory
/// encryption and attestation-gated disk keys, which apply identically at every
/// tier. Stored as a small integer; append-only.
#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum MarketplaceTrustTier {
    /// Anonymous operator. Tightest caps, last upgrade ring.
    #[default]
    Untrusted = 0,
    /// Operator has been through whatever identity checks are in force.
    Verified = 1,
    /// Commercial partner with a contractual relationship.
    Partner = 2,
}

impl Display for MarketplaceTrustTier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MarketplaceTrustTier::Untrusted => "untrusted",
            MarketplaceTrustTier::Verified => "verified",
            MarketplaceTrustTier::Partner => "partner",
        })
    }
}

impl FromStr for MarketplaceTrustTier {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "untrusted" => Ok(MarketplaceTrustTier::Untrusted),
            "verified" => Ok(MarketplaceTrustTier::Verified),
            "partner" => Ok(MarketplaceTrustTier::Partner),
            other => anyhow::bail!("Invalid marketplace trust tier: {}", other),
        }
    }
}

/// A user who has enrolled to sell compute on the marketplace.
///
/// Payout configuration mirrors [`Referral`] field for field, because both are
/// an accrued balance paid out to a user over the same rails.
#[derive(FromRow, Clone, Debug, Default)]
pub struct MarketplaceOperator {
    /// Unique id of this operator enrolment
    pub id: u64,
    /// The user that owns this enrolment (one per user)
    pub user_id: u64,
    /// Payout target address. Its type is determined by `mode`: a Lightning
    /// address for `LightningAddress`, an on-chain Bitcoin address for
    /// `OnChain`. `None` for modes that need no address (e.g. `Nwc`).
    pub address: Option<String>,
    /// How the operator is paid their revenue share.
    pub mode: PayoutMode,
    /// Optional operator-chosen minimum accrued earnings (in **satoshis**)
    /// before an automated payout is made, so many tiny payments can be batched
    /// into one. `None` uses the system minimum; when set, the effective
    /// threshold is `max(system_minimum, payout_threshold)`.
    #[sqlx(default)]
    pub payout_threshold: Option<u64>,
    /// Optional per-operator revenue share override, as a whole percentage of
    /// the invoice value of VMs running on this operator's nodes. `None` falls
    /// back to `company.marketplace_rate`.
    #[sqlx(default)]
    pub rate: Option<f32>,
    /// Whether this operator's nodes may take new VMs at all. Set to `false` by
    /// an admin to stop placement across every node they own without deleting
    /// anything or withholding already-accrued earnings.
    pub enabled: bool,
    /// When this enrolment was created
    pub created: DateTime<Utc>,
}

/// A tunnel LNVPS has **assigned**: who owns it, what key terminates it, and
/// which inner addresses it was given.
///
/// This is desired state. [`RouterTunnel`] is the *observed* state discovered on
/// a router; the two are reconciled, and a tunnel that disappears from a router
/// is drift to be reported rather than an allocation that quietly vanished.
///
/// One shape serves marketplace node data planes, user VPNs and BGP peerings. There is no `purpose`, and [`user_id`](Self::user_id) is not one:
/// what a tunnel is *for* is decided by whichever table links to it —
/// [`MarketplaceNode::tunnel_id`] today, a VPN or BGP table later. This record
/// answers only who owns the allocation, what key terminates it, and which
/// addresses and route server it was given.
#[derive(FromRow, Clone, Debug, Default)]
pub struct Tunnel {
    /// Unique id of this tunnel
    pub id: u64,
    /// Encapsulation. Values match [`RouterTunnelKind`] so desired and observed
    /// state compare directly.
    pub kind: RouterTunnelKind,
    /// The customer account this allocation belongs to: the merchant account
    /// for a marketplace operator, the requesting user for a BGP tunnel or a
    /// VPN. Always a real account — these are tunnels sold to somebody, not
    /// LNVPS's internal plumbing. Says nothing about what the tunnel is for.
    pub user_id: u64,
    /// Route server terminating this tunnel. `None` until one is chosen.
    pub router_id: Option<u64>,
    /// The pool this tunnel's inner addresses were carved from, and therefore
    /// which interface its peer belongs to. `None` only for a tunnel allocated
    /// outside a pool at all — a hand-configured peering — which is why
    /// [`router_id`](Self::router_id) is still here.
    ///
    /// A VPN device is *not* such a case, despite being reachable in every
    /// region: it has one row per interface, each naming its own pool. See
    /// [`VpnDevice`].
    ///
    /// The database enforces `(pool_id, router_id)` against the pool's own
    /// `(id, router_id)`, so the two copies of "which router" cannot disagree.
    #[sqlx(default)]
    pub pool_id: Option<u64>,
    /// Interface/peer name to configure on the router; correlates with
    /// [`RouterTunnel::name`] once realised
    pub name: String,
    /// The remote end's public key, generated by the peer. We never hold the
    /// private half.
    pub peer_pubkey: Option<Vec<u8>>,
    /// Peer endpoint (`host:port`) when it is reachable. Usually `None` — peers
    /// behind NAT dial out and the router learns the endpoint.
    pub peer_endpoint: Option<String>,
    /// Inner IPv4 address assigned by LNVPS, as CIDR
    pub address4: Option<String>,
    /// Inner IPv6 address assigned by LNVPS, as CIDR
    pub address6: Option<String>,
    /// Persistent keepalive in seconds; `None` leaves it to the peer
    pub keepalive: Option<u16>,
    /// Whether this tunnel should be configured on the router at all
    pub enabled: bool,
    /// When this tunnel was allocated
    pub created: DateTime<Utc>,
}

/// Where tunnel inner addresses are allocated from.
///
/// The tunnel equivalent of [`IpRange`]: a block to carve links out of, scoped
/// to a region, attached to the device that terminates them. A pool is not a
/// set of columns on [`Router`] because a route server can terminate several
/// WireGuard interfaces and a peer belongs to an interface, not to a machine.
#[derive(FromRow, Clone, Debug, Default)]
pub struct TunnelPool {
    /// Unique id of this pool
    pub id: u64,
    /// The route server that terminates peers allocated from this pool
    pub router_id: u64,
    /// The region whose nodes this pool serves. Guest traffic leaves through
    /// the route server, so a tunnel must terminate in the same region the
    /// guest's addresses came from.
    pub region_id: u64,
    /// Admin label. Not an identifier.
    pub name: String,
    /// The address on the route server that peers send to. Not derived from
    /// [`Router::url`], which is a management endpoint and says nothing about
    /// the data plane.
    pub listen_addr: String,
    /// The UDP port the interface listens on, and the port peers dial.
    ///
    /// Unique per route server: a WireGuard interface listens on every local
    /// address at its port, so two interfaces on one machine collide over the
    /// port rather than the address.
    pub listen_port: u16,
    /// The interface's private key, base64, encrypted at rest.
    ///
    /// LNVPS generates it and configures the interface itself — a pool that
    /// only recorded somebody else's public key could describe an interface but
    /// never create one. Peers are the other way round: a node generates its
    /// own keypair and presents only the public half.
    pub private_key: EncryptedString,
    /// The interface's public key, handed to peers. Derived from
    /// [`private_key`](Self::private_key), so the two can be checked against
    /// each other rather than trusted.
    pub public_key: Vec<u8>,
    /// Inner IPv4 block that point-to-point links are carved from
    pub cidr4: Option<String>,
    /// Inner IPv6 block that point-to-point links are carved from
    pub cidr6: Option<String>,
    /// Persistent keepalive handed to peers, in seconds
    pub keepalive: Option<u16>,
    /// MTU peers should use inside the tunnel. WireGuard's overhead means this
    /// is not 1500, and getting it wrong hangs large transfers rather than
    /// failing outright.
    pub mtu: u16,
    /// Whether new allocations may be made from this pool. Disabling stops new
    /// placements without touching what is already carved out of it.
    pub enabled: bool,
    /// How many times this interface's desired state has changed.
    ///
    /// Only meaningful for a pool on a [`RouterKind::Lvd`] router, which
    /// asks for its configuration rather than being given it: the route server
    /// sends the generation it last applied and is answered `304` when nothing
    /// has moved. Bumped where a pushed pool would have been pushed, so there
    /// is one list of things that change an interface rather than two.
    pub generation: u64,
    /// When this pool was created
    pub created: DateTime<Utc>,
}

impl TunnelPool {
    /// The WireGuard interface this pool is configured as, derived from its id.
    ///
    /// Derived rather than stored, and prefixed, for three reasons: a route
    /// server also carries interfaces LNVPS did not configure and a managed one
    /// must never be confused with those; ids are unique, so two pools cannot
    /// be given the same name; and a stored name could be edited to point at an
    /// interface the pool does not own, which the next sync would rewrite.
    ///
    /// Stays inside the kernel's 15-character interface-name limit for any id
    /// short of 12 digits.
    pub fn interface(&self) -> String {
        format!("wgln{}", self.id)
    }

    /// What a peer dials, as `host:port`.
    ///
    /// Derived rather than stored, so the address a peer is told to send to
    /// cannot disagree with the socket LNVPS configured. IPv6 is bracketed,
    /// which is what `wg` expects and what a naive string join gets wrong.
    pub fn endpoint(&self) -> String {
        let host = self.listen_addr.trim();
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]:{}", self.listen_port)
        } else {
            format!("{host}:{}", self.listen_port)
        }
    }
}

/// The address space a VPN device lives in, and the settings its config carries.
///
/// A device is addressed from the block on the interfaces terminating it, like
/// every other peer. What is specific to a VPN is that every one of those
/// interfaces shares a single block, so a device keeps one address in every
/// region; that is enforced when a pool is linked to a service.
#[derive(FromRow, Clone, Debug, Default)]
pub struct VpnService {
    /// Unique id of this service
    pub id: u64,
    /// Admin label. Not an identifier.
    pub name: String,
    /// The selling company. Named directly rather than taken from a region,
    /// because a VPN plan has no region: a device works in all of them.
    pub company_id: u64,
    /// Recurring price of a plan on this service
    pub amount: u64,
    /// Currency of [`amount`](Self::amount) and [`setup_amount`](Self::setup_amount)
    pub currency: String,
    /// How many [`interval_type`](Self::interval_type) units one billing period is
    pub interval_amount: u64,
    /// The billing period unit
    pub interval_type: IntervalType,
    /// One-off amount charged on the first payment
    pub setup_amount: u64,
    /// Resolvers handed to clients in the generated config, comma-separated.
    ///
    /// A device reaches the internet through the route server's own NAT and has
    /// no resolver of its own, so without this the client keeps using whatever
    /// its local network gave it and leaks every lookup around the tunnel.
    pub dns: Option<String>,
    /// Devices an account here may register unless its own row says otherwise.
    /// [`VpnSubscription::device_limit`] is what is enforced.
    pub default_device_limit: u8,
    /// Whether new subscriptions and devices may be created here
    pub enabled: bool,
    /// When this service was created
    pub created: DateTime<Utc>,
}

impl VpnService {
    /// The resolvers to write into a client config, split and trimmed.
    ///
    /// Empty when none are set, so a caller can omit the `DNS` line rather than
    /// writing a blank one that `wg-quick` rejects.
    pub fn dns_servers(&self) -> Vec<String> {
        self.dns
            .as_deref()
            .map(|d| {
                d.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// A prefix routed behind a tunnel's peer.
///
/// A peer's `AllowedIPs` is its own addresses plus whatever lives behind it,
/// and this is the second part. Recording it keeps the planner from having to
/// ask what a tunnel is for: a marketplace node has its guests' addresses here,
/// a VPN device has nothing, and neither case is special to the code that reads
/// it.
///
/// A cache of desired state, not an authority. Whoever owns a tunnel's purpose
/// recomputes these before a reconcile, so a missed write is corrected on the
/// next pass rather than silently black-holing a customer.
#[derive(FromRow, Clone, Debug, Default)]
pub struct TunnelRoute {
    /// The tunnel whose peer carries this prefix
    pub tunnel_id: u64,
    /// The prefix, as CIDR
    pub prefix: String,
    /// When it was first recorded
    pub created: DateTime<Utc>,
}

/// Which interfaces terminate a VPN service.
///
/// The association is recorded here rather than as a column on [`TunnelPool`]:
/// a pool is an opaque managed WireGuard interface and is not concerned with
/// what is carried over it, the same way a [`Tunnel`] has no purpose of its own
/// and is pointed at by [`MarketplaceNode::tunnel_id`].
#[derive(FromRow, Clone, Debug, Default)]
pub struct VpnServicePool {
    /// The service whose devices this interface carries
    pub vpn_service_id: u64,
    /// The interface. Primary key: one interface terminates at most one
    /// service, because two peer sets on one interface would reconcile against
    /// each other, each removing the other's peers as unclaimed.
    pub tunnel_pool_id: u64,
    /// When the link was made
    pub created: DateTime<Utc>,
}

/// A customer's VPN plan.
///
/// One per account. The device allowance is the service's
/// ([`VpnService::default_device_limit`]): one flat price per service is what
/// is sold, so a per-plan number would have no price attached to it.
///
/// There is no active or suspended field. Whether the plan is paid for is
/// [`Subscription::is_setup`] and [`Subscription::expires`], reached through the
/// line item; a copy here would be a second answer free to disagree with the
/// first. Suspension is therefore not a write: the planner reads billing state,
/// so a lapsed plan stops being configured on the next reconcile and a paid one
/// returns without anything having to remember to re-enable it.
#[derive(FromRow, Clone, Debug, Default)]
pub struct VpnSubscription {
    /// Unique id of this plan
    pub id: u64,
    /// Which service its devices belong to, and so which interfaces terminate
    /// them and what they cost
    pub vpn_service_id: u64,
    /// The account this plan belongs to
    pub user_id: u64,
    /// The line item billing for this plan.
    ///
    /// Stable for its life: a renewal is a payment against the existing
    /// subscription, not a new line item, so a customer who lapses and returns
    /// renews what they already have and their devices need no repointing.
    pub subscription_line_item_id: u64,
    /// When this plan was created
    pub created: DateTime<Utc>,
}

/// One registered device: a phone, a laptop.
///
/// The key and addresses are not here: a device is a set of WireGuard peers,
/// and a peer is a [`Tunnel`] -- the same table as a marketplace node's,
/// terminated by the same interfaces and planned by the same code.
///
/// One peer **per interface**, not one per device. A `tunnel` row means a peer
/// on an interface, which is what its `pool_id`, `router_id` and their
/// composite foreign key are for. A device carried in three regions is three
/// rows, all holding the same key and the same addresses, because that identity
/// working everywhere is the product. Modelling it as a single row left
/// `pool_id` NULL and made every question a pool can be asked -- what do you
/// carry, is your block still big enough -- return the wrong answer.
///
/// What is left here is only what makes it a device: which plan, which slot,
/// and what the customer calls it.
#[derive(FromRow, Clone, Debug, Default)]
pub struct VpnDevice {
    /// Unique id of this device
    pub id: u64,
    /// The plan this device is registered against
    pub vpn_subscription_id: u64,
    /// Which of the plan's device slots this occupies, counted from zero.
    ///
    /// Exists to make the device limit unforgeable: counting rows and then
    /// inserting is a race two concurrent registrations win together, while
    /// claiming the lowest free slot against `uk_vpn_device_slot` means the
    /// database rejects the loser.
    pub slot: u8,
    /// The customer's label. Never sent to a route server; [`Tunnel::name`] is
    /// what the route server sees.
    pub name: String,
    /// Its peers are `vpn_device_tunnel` rows, one per interface the service
    /// terminates, all carrying the same key and the same addresses. There is
    /// no single `tunnel_id`: a device carried in three regions is three peers,
    /// because a `tunnel` row means a peer on an interface.
    ///
    /// When this device was registered
    pub created: DateTime<Utc>,
}

/// A single machine offered by an operator.
///
/// One probe's findings on a node.
///
/// A series rather than a verdict: one bad run is a bad afternoon, a trend is a
/// node to act on. What was asked for is recorded alongside what was measured,
/// because regions sell different templates and raw seconds across different
/// shapes rank machines by what we happened to request.
#[derive(FromRow, Clone, Debug, Default, PartialEq)]
pub struct MarketplaceNodeHealth {
    pub id: u64,
    pub node_id: u64,
    pub created: DateTime<Utc>,
    /// Whether the probe completed. A failure is a result, and is kept: a node
    /// that never completes one looks identical to a node nobody probed unless
    /// the failures are written down.
    pub passed: bool,
    /// Why it failed, in the words of whatever failed.
    pub failure: Option<String>,
    /// Asking for the VM to being able to log into it — what a customer waits.
    pub provision_ms: Option<u32>,
    /// Memory the guest allocated *and touched*, in MB. Allocation alone proves
    /// nothing where the host overcommits.
    pub memory_mb: Option<u32>,
    pub disk_write_mb: Option<u32>,
    pub disk_read_mb: Option<u32>,
    /// The shape that was asked for, denormalised so a template edited later
    /// cannot change what an old measurement appears to say.
    pub cpu: u16,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub image: String,
}

/// There is deliberately no region here: an approved node's region lives on its
/// backing [`VmHost`], which is what capacity and placement read. A second copy
/// would be free to drift as soon as an admin edited the host, and the copy
/// nothing reads is the one that would end up wrong.
#[derive(FromRow, Clone, Debug, Default)]
pub struct MarketplaceNode {
    /// Unique id of this node
    pub id: u64,
    /// The operator that owns the hardware
    pub operator_id: u64,
    /// Operator-chosen display label. Not an identifier — not unique.
    pub name: String,
    /// Revocation counter for this node's token, compared against the `ver`
    /// claim on every call the node makes. Bumping it invalidates every token
    /// issued for this node — and, unlike the operator's `session_version`,
    /// nothing else.
    pub token_version: u32,
    /// Approval lifecycle state
    pub status: MarketplaceNodeStatus,
    /// Placement-policy trust tier
    pub trust_tier: MarketplaceTrustTier,
    /// SHA-256 of the DER certificate the node's control API serves, pinned by
    /// LNVPS on every call to it. `None` until the node first registers.
    ///
    /// Unique across the fleet: two nodes presenting the same certificate would
    /// mean either can answer for the other, which is what the pin prevents.
    pub tls_fingerprint: Option<Vec<u8>>,
    /// The PEM certificate LNVPS trusts when driving this node's libvirtd.
    ///
    /// The whole certificate rather than a hash, unlike `tls_fingerprint`: our
    /// own HTTP client can compare a hash of what it was shown, but libvirt's
    /// client verifies a chain against a CA file, and a hash gives it nothing to
    /// read. `None` until the node has a tunnel address to name in it.
    pub libvirt_cert: Option<String>,
    /// The node's data plane, once assigned. `None` until then; a tunnel backs
    /// exactly one node.
    pub tunnel_id: Option<u64>,
    /// Last control-channel contact. `None` until the node first connects.
    pub last_seen: Option<DateTime<Utc>>,
    /// The line item whose payment covers this node's one-off listing fee.
    /// `None` until the operator starts the purchase. A node cannot be approved
    /// until the subscription behind this line item is paid.
    pub subscription_line_item_id: Option<u64>,
    /// When this node was registered
    pub created: DateTime<Utc>,
}

impl Display for PayoutMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PayoutMode::LightningAddress => "lightning_address",
            PayoutMode::Nwc => "nwc",
            PayoutMode::AccountCredit => "account_credit",
            PayoutMode::OnChain => "on_chain",
        })
    }
}

impl FromStr for PayoutMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "lightning_address" | "lightning" | "lnaddress" => Ok(PayoutMode::LightningAddress),
            "nwc" => Ok(PayoutMode::Nwc),
            "account_credit" | "credit" => Ok(PayoutMode::AccountCredit),
            "on_chain" | "onchain" => Ok(PayoutMode::OnChain),
            other => anyhow::bail!("Invalid payout mode: {}", other),
        }
    }
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[repr(u16)]
pub enum PaymentMethod {
    #[default]
    Lightning,
    Revolut,
    Paypal,
    Stripe,
    /// On-chain Bitcoin payments
    OnChain,
    /// A cryptocurrency (XMR, LTC, ETH, USDTTRC) paid through a third-party swap into our on-chain Bitcoin wallet
    FixedFloat,
    Gateway,
    Scruple,
}

impl PaymentMethod {
    pub const ALL: [PaymentMethod; 8] = [
        PaymentMethod::Lightning,
        PaymentMethod::Revolut,
        PaymentMethod::Paypal,
        PaymentMethod::Stripe,
        PaymentMethod::OnChain,
        PaymentMethod::FixedFloat,
        PaymentMethod::Gateway,
        PaymentMethod::Scruple,
    ];

    pub fn api_name(&self) -> String {
        self.to_string().to_lowercase()
    }
}

#[derive(Type, Clone, Copy, Debug, Default, PartialEq)]
#[repr(u16)]
pub enum PaymentType {
    #[default]
    Renewal = 0,
    Upgrade = 1,
}

impl Display for PaymentMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentMethod::Lightning => write!(f, "Lightning"),
            PaymentMethod::Revolut => write!(f, "Revolut"),
            PaymentMethod::Paypal => write!(f, "PayPal"),
            PaymentMethod::Stripe => write!(f, "Stripe"),
            PaymentMethod::OnChain => write!(f, "OnChain"),
            PaymentMethod::FixedFloat => write!(f, "FixedFloat"),
            PaymentMethod::Gateway => write!(f, "Gateway"),
            PaymentMethod::Scruple => write!(f, "Scruple"),
        }
    }
}

impl FromStr for PaymentMethod {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "lightning" => Ok(PaymentMethod::Lightning),
            "revolut" => Ok(PaymentMethod::Revolut),
            "paypal" => Ok(PaymentMethod::Paypal),
            "stripe" => Ok(PaymentMethod::Stripe),
            "onchain" => Ok(PaymentMethod::OnChain),
            "fixedfloat" => Ok(PaymentMethod::FixedFloat),
            "gateway" => Ok(PaymentMethod::Gateway),
            "scruple" => Ok(PaymentMethod::Scruple),
            _ => bail!("Unknown payment method: {}", s),
        }
    }
}

impl Display for PaymentType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentType::Renewal => write!(f, "Renewal"),
            PaymentType::Upgrade => write!(f, "Upgrade"),
        }
    }
}

impl FromStr for PaymentType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "renewal" => Ok(PaymentType::Renewal),
            "upgrade" => Ok(PaymentType::Upgrade),
            _ => bail!("Unknown payment type: {}", s),
        }
    }
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct NostrDomain {
    pub id: u64,
    pub owner_id: u64,
    pub name: String,
    pub created: DateTime<Utc>,
    pub enabled: bool,
    pub relays: Option<String>,
    pub handles: i64,
    pub last_status_change: DateTime<Utc>,
    pub activation_hash: Option<String>,
    pub http_only: bool,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct NostrDomainHandle {
    pub id: u64,
    pub domain_id: u64,
    pub handle: String,
    pub created: DateTime<Utc>,
    pub pubkey: Vec<u8>,
    pub relays: Option<String>,
}

#[derive(FromRow, Clone, Debug, Default)]
pub struct Company {
    pub id: u64,
    pub created: DateTime<Utc>,
    pub name: String,
    pub address_1: Option<String>,
    pub address_2: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub country_code: Option<String>,
    pub tax_id: Option<String>,
    pub postcode: Option<String>,
    pub phone: Option<String>,
    pub email: Option<String>,
    pub base_currency: String,
    /// Default referral commission, as a whole percentage of a referred VM's
    /// first payment (e.g. `10.0` = 10%). Applies when the referrer has no
    /// per-referrer override. `0` disables commission for this company.
    #[sqlx(default)]
    pub referral_rate: f32,
    /// Maximum number of days a subscription may be prepaid/renewed in advance.
    /// A renewal is rejected once it would push the subscription expiry beyond
    /// `now + max_prepay_days`. `0` means "inherit the global default".
    #[sqlx(default)]
    pub max_prepay_days: u16,
    /// Default marketplace revenue share, as a whole percentage of the invoice
    /// value of VMs running on an operator's nodes (e.g. `70.0` = 70%). Applies
    /// when the operator has no per-operator override. `0` disables revenue
    /// share for this company.
    #[sqlx(default)]
    pub marketplace_rate: f32,
    /// One-off fee charged per marketplace node before it can be approved, in
    /// this company's `base_currency`. `0` requires no fee, which makes the
    /// approval gate a no-op.
    #[sqlx(default)]
    pub marketplace_node_fee: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RegionStats {
    pub host_count: u64,
    pub total_vms: u64,
    pub total_cpu_cores: u64,
    pub total_memory_bytes: u64,
    pub total_ip_assignments: u64,
    /// Active IPv4 assignments (assignments whose `ip_range` is an IPv4 CIDR)
    pub ipv4_assignments: u64,
    /// Active IPv6 assignments (assignments whose `ip_range` is an IPv6 CIDR)
    pub ipv6_assignments: u64,
    /// IP ranges configured in the region, enabled or not.
    pub ip_ranges: u64,
    /// VM templates sold in the region, enabled or not.
    pub vm_templates: u64,
    /// App clusters in the region.
    pub app_clusters: u64,
    /// Live (non-deleted) app deployments on those clusters.
    pub app_deployments: u64,
    /// Tunnel pools terminating in the region.
    pub tunnel_pools: u64,
    /// Distinct VPN services sold in the region, i.e. those with a pool here.
    pub vpn_services: u64,
    /// Distinct routers serving the region, counted through the tunnel pools
    /// that terminate here and the access policies its IP ranges use. A router
    /// has no region of its own, so this is the only thing "routers in a
    /// region" can mean.
    pub routers: u64,
}

#[derive(Clone, Debug, sqlx::Type)]
#[repr(u16)]
pub enum VmHistoryActionType {
    Created = 0,
    Started = 1,
    Stopped = 2,
    Restarted = 3,
    Deleted = 4,
    Expired = 5,
    Renewed = 6,
    Reinstalled = 7,
    StateChanged = 8,
    PaymentReceived = 9,
    ConfigurationChanged = 10,
    Transferred = 11,
    /// Money returned to the customer for this VM (issue #193). Recorded when
    /// a refund is entered against one of the VM's payments, so the audit trail
    /// shows the reversal next to the `PaymentReceived` it undoes.
    Refunded = 12,
    /// The VM changed host (issue #66). Written both for an admin-requested
    /// migration and for a placement change discovered on the hosts, so the
    /// audit trail shows where a VM has physically lived.
    Migrated = 13,
    SnapshotCreated = 14,
    SnapshotRestored = 15,
    SnapshotDeleted = 16,
    MigrationProgress = 17,
}

impl Display for VmHistoryActionType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            VmHistoryActionType::Created => write!(f, "created"),
            VmHistoryActionType::Started => write!(f, "started"),
            VmHistoryActionType::Stopped => write!(f, "stopped"),
            VmHistoryActionType::Restarted => write!(f, "restarted"),
            VmHistoryActionType::Deleted => write!(f, "deleted"),
            VmHistoryActionType::Expired => write!(f, "expired"),
            VmHistoryActionType::Renewed => write!(f, "renewed"),
            VmHistoryActionType::Reinstalled => write!(f, "reinstalled"),
            VmHistoryActionType::StateChanged => write!(f, "state_changed"),
            VmHistoryActionType::PaymentReceived => write!(f, "payment_received"),
            VmHistoryActionType::ConfigurationChanged => write!(f, "configuration_changed"),
            VmHistoryActionType::Transferred => write!(f, "transferred"),
            VmHistoryActionType::Refunded => write!(f, "refunded"),
            VmHistoryActionType::Migrated => write!(f, "migrated"),
            VmHistoryActionType::SnapshotCreated => write!(f, "snapshot_created"),
            VmHistoryActionType::SnapshotRestored => write!(f, "snapshot_restored"),
            VmHistoryActionType::SnapshotDeleted => write!(f, "snapshot_deleted"),
            VmHistoryActionType::MigrationProgress => write!(f, "migration_progress"),
        }
    }
}

impl FromStr for VmHistoryActionType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "created" => Ok(VmHistoryActionType::Created),
            "started" => Ok(VmHistoryActionType::Started),
            "stopped" => Ok(VmHistoryActionType::Stopped),
            "restarted" => Ok(VmHistoryActionType::Restarted),
            "deleted" => Ok(VmHistoryActionType::Deleted),
            "expired" => Ok(VmHistoryActionType::Expired),
            "renewed" => Ok(VmHistoryActionType::Renewed),
            "reinstalled" => Ok(VmHistoryActionType::Reinstalled),
            "state_changed" => Ok(VmHistoryActionType::StateChanged),
            "payment_received" => Ok(VmHistoryActionType::PaymentReceived),
            "configuration_changed" => Ok(VmHistoryActionType::ConfigurationChanged),
            "transferred" => Ok(VmHistoryActionType::Transferred),
            "refunded" => Ok(VmHistoryActionType::Refunded),
            "migrated" => Ok(VmHistoryActionType::Migrated),
            "snapshot_created" => Ok(VmHistoryActionType::SnapshotCreated),
            "snapshot_restored" => Ok(VmHistoryActionType::SnapshotRestored),
            "snapshot_deleted" => Ok(VmHistoryActionType::SnapshotDeleted),
            "migration_progress" => Ok(VmHistoryActionType::MigrationProgress),
            _ => Err(anyhow!("unknown VM history action type: {}", s)),
        }
    }
}

#[derive(FromRow, Clone, Debug)]
pub struct VmHistory {
    pub id: u64,
    pub vm_id: u64,
    pub action_type: VmHistoryActionType,
    pub timestamp: DateTime<Utc>,
    pub initiated_by_user: Option<u64>,
    pub previous_state: Option<Vec<u8>>,
    pub new_state: Option<Vec<u8>>,
    pub metadata: Option<Vec<u8>>,
    pub description: Option<String>,
}

// RBAC Models

/// Administrative role definition
#[derive(FromRow, Clone, Debug)]
pub struct AdminRole {
    pub id: u64,
    pub name: String,
    pub description: Option<String>,
    pub is_system_role: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Role permission mapping
#[derive(FromRow, Clone, Debug)]
pub struct AdminRolePermission {
    pub id: u64,
    pub role_id: u64,
    pub resource: u16, // AdminResource enum value
    pub action: u16,   // AdminAction enum value
    pub created_at: DateTime<Utc>,
}

/// User role assignment
#[derive(FromRow, Clone, Debug)]
pub struct AdminRoleAssignment {
    pub id: u64,
    pub user_id: u64,
    pub role_id: u64,
    pub assigned_by: Option<u64>,
    pub assigned_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Administrative resources that can be managed
#[derive(Clone, Copy, Debug, sqlx::Type, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum AdminResource {
    Users = 0,
    VirtualMachines = 1,
    Hosts = 2,
    Payments = 3,
    Analytics = 4,
    System = 5,
    Roles = 6,
    Audit = 7,
    AccessPolicy = 8,
    Company = 9,
    IpRange = 10,
    Router = 11,
    VmCustomPricing = 12,
    HostRegion = 13,
    VmOsImage = 14,
    VmPayment = 15,
    VmTemplate = 16,
    Subscriptions = 17,
    SubscriptionLineItems = 18,
    SubscriptionPayments = 19,
    IpSpace = 20,
    PaymentMethodConfig = 21,
    DnsServer = 22,
    UserPaymentMethod = 23,
    ResourceCost = 24,
    Referral = 25,
    App = 26,
    /// Customer app deployments (read/write name, custom domain, config) —
    /// distinct from the catalog `App` resource.
    AppDeployment = 27,
    /// Marketplace node lifecycle: approval, suspension, draining, trust tier.
    /// Deliberately separate from [`AdminResource::MarketplaceOperator`] so
    /// that stopping a misbehaving node does not also require the ability to
    /// change what its operator is paid.
    MarketplaceNode = 28,
    /// Marketplace operator enrolment: revenue share, payout config, and
    /// whether the operator may take placements at all. This is a money
    /// control; see [`AdminResource::MarketplaceNode`].
    MarketplaceOperator = 29,
    /// Support-agent conversations: reading customer transcripts and managing
    /// what the agent remembers of them.
    ///
    /// Its own resource rather than part of [`AdminResource::Users`] because a
    /// transcript is raw customer PII — addresses, IPs, and whatever a customer
    /// pasted into a support request — which is a wider disclosure than the
    /// account fields `users::view` implies. Granting it is a separate decision.
    SupportAgent = 30,
    /// Discount campaigns: codes, their CEL rules and redemption reporting.
    ///
    /// Separate from [`AdminResource::Payments`] because creating a discount is
    /// authority to give money away — a pricing decision, not payment
    /// administration.
    Discount = 31,
    /// The VPN product itself: price, DNS, device allowance, and which
    /// interfaces terminate it.
    ///
    /// Separate from [`AdminResource::VpnSubscription`] because changing what
    /// the product costs, or which regions it is sold in, is a pricing decision
    /// that everyone who has bought it is subject to. Revoking one customer's
    /// stolen laptop is not, and should not require it.
    VpnService = 32,
    /// Customer VPN plans and the devices registered against them: reading who
    /// has what, and revoking a device.
    ///
    /// Revocation is the operational half of the product -- a lost phone, or a
    /// key that has to stop working now -- so support needs it without also
    /// being able to reprice the service.
    VpnSubscription = 33,
    /// A customer's account credit balance: reading the balance and ledger, and
    /// adjusting it (a manual top-up or clawback).
    ///
    /// Its own resource rather than part of [`AdminResource::Payments`] because
    /// adjusting a balance is authority to create or destroy money the customer
    /// can spend against invoices.
    AccountCredit = 34,
    /// Abuse cases: reports against a customer's service, the actions taken and
    /// the customer's challenges. Its own resource because a decision here
    /// suspends a customer's service and is sent to them as a legal notice.
    Abuse = 35,
    VmAddonPrice = 36,
    IpOrder = 37,
    Sanctions = 38,
}

/// Actions that can be performed on administrative resources
#[derive(Clone, Copy, Debug, sqlx::Type, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum AdminAction {
    Create = 0,
    View = 1, // Covers both read single item and list multiple items
    Update = 2,
    Delete = 3,
    /// Bulk mutation across many resources at once (e.g. extend all VMs).
    /// Held separately from `Update` so a fleet-wide action can be granted
    /// independently of ordinary single-resource edits.
    BulkUpdate = 4,
}

impl Display for AdminResource {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminResource::Users => write!(f, "users"),
            AdminResource::VirtualMachines => write!(f, "virtual_machines"),
            AdminResource::Hosts => write!(f, "hosts"),
            AdminResource::Payments => write!(f, "payments"),
            AdminResource::Analytics => write!(f, "analytics"),
            AdminResource::System => write!(f, "system"),
            AdminResource::Roles => write!(f, "roles"),
            AdminResource::Audit => write!(f, "audit"),
            AdminResource::AccessPolicy => write!(f, "access_policy"),
            AdminResource::Company => write!(f, "company"),
            AdminResource::IpRange => write!(f, "ip_range"),
            AdminResource::Router => write!(f, "router"),
            AdminResource::VmCustomPricing => write!(f, "vm_custom_pricing"),
            AdminResource::HostRegion => write!(f, "host_region"),
            AdminResource::VmOsImage => write!(f, "vm_os_image"),
            AdminResource::VmPayment => write!(f, "vm_payment"),
            AdminResource::VmTemplate => write!(f, "vm_template"),
            AdminResource::Subscriptions => write!(f, "subscriptions"),
            AdminResource::SubscriptionLineItems => write!(f, "subscription_line_items"),
            AdminResource::SubscriptionPayments => write!(f, "subscription_payments"),
            AdminResource::IpSpace => write!(f, "ip_space"),
            AdminResource::PaymentMethodConfig => write!(f, "payment_method_config"),
            AdminResource::DnsServer => write!(f, "dns_server"),
            AdminResource::UserPaymentMethod => write!(f, "user_payment_method"),
            AdminResource::ResourceCost => write!(f, "resource_cost"),
            AdminResource::Referral => write!(f, "referral"),
            AdminResource::Discount => write!(f, "discount"),
            AdminResource::VpnService => write!(f, "vpn_service"),
            AdminResource::VpnSubscription => write!(f, "vpn_subscription"),
            AdminResource::App => write!(f, "app"),
            AdminResource::AppDeployment => write!(f, "app_deployment"),
            AdminResource::MarketplaceNode => write!(f, "marketplace_node"),
            AdminResource::MarketplaceOperator => write!(f, "marketplace_operator"),
            AdminResource::SupportAgent => write!(f, "support_agent"),
            AdminResource::AccountCredit => write!(f, "account_credit"),
            AdminResource::Abuse => write!(f, "abuse"),
            AdminResource::VmAddonPrice => write!(f, "vm_addon_price"),
            AdminResource::IpOrder => write!(f, "ip_order"),
            AdminResource::Sanctions => write!(f, "sanctions"),
        }
    }
}

impl FromStr for AdminResource {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "users" => Ok(AdminResource::Users),
            "virtual_machines" | "vms" => Ok(AdminResource::VirtualMachines),
            "hosts" => Ok(AdminResource::Hosts),
            "payments" => Ok(AdminResource::Payments),
            "analytics" => Ok(AdminResource::Analytics),
            "system" => Ok(AdminResource::System),
            "roles" => Ok(AdminResource::Roles),
            "audit" => Ok(AdminResource::Audit),
            "access_policy" => Ok(AdminResource::AccessPolicy),
            "company" => Ok(AdminResource::Company),
            "ip_range" => Ok(AdminResource::IpRange),
            "router" => Ok(AdminResource::Router),
            "vm_custom_pricing" => Ok(AdminResource::VmCustomPricing),
            "host_region" => Ok(AdminResource::HostRegion),
            "vm_os_image" => Ok(AdminResource::VmOsImage),
            "vm_payment" => Ok(AdminResource::VmPayment),
            "vm_template" => Ok(AdminResource::VmTemplate),
            "subscriptions" => Ok(AdminResource::Subscriptions),
            "subscription_line_items" => Ok(AdminResource::SubscriptionLineItems),
            "subscription_payments" => Ok(AdminResource::SubscriptionPayments),
            "ip_space" => Ok(AdminResource::IpSpace),
            "payment_method_config" => Ok(AdminResource::PaymentMethodConfig),
            "dns_server" => Ok(AdminResource::DnsServer),
            "user_payment_method" => Ok(AdminResource::UserPaymentMethod),
            "resource_cost" => Ok(AdminResource::ResourceCost),
            "referral" => Ok(AdminResource::Referral),
            "app" => Ok(AdminResource::App),
            "app_deployment" | "app_deployments" => Ok(AdminResource::AppDeployment),
            "marketplace_node" | "marketplace_nodes" => Ok(AdminResource::MarketplaceNode),
            "marketplace_operator" | "marketplace_operators" => {
                Ok(AdminResource::MarketplaceOperator)
            }
            "support_agent" => Ok(AdminResource::SupportAgent),
            "discount" | "discounts" => Ok(AdminResource::Discount),
            "vpn_service" | "vpn_services" => Ok(AdminResource::VpnService),
            "vpn_subscription" | "vpn_subscriptions" => Ok(AdminResource::VpnSubscription),
            "account_credit" | "account_credits" => Ok(AdminResource::AccountCredit),
            "abuse" => Ok(AdminResource::Abuse),
            "vm_addon_price" | "vm_addon_prices" => Ok(AdminResource::VmAddonPrice),
            "ip_order" | "ip_orders" => Ok(AdminResource::IpOrder),
            "sanctions" => Ok(AdminResource::Sanctions),
            _ => Err(anyhow!("unknown admin resource: {}", s)),
        }
    }
}

impl TryFrom<u16> for AdminResource {
    type Error = anyhow::Error;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(AdminResource::Users),
            1 => Ok(AdminResource::VirtualMachines),
            2 => Ok(AdminResource::Hosts),
            3 => Ok(AdminResource::Payments),
            4 => Ok(AdminResource::Analytics),
            5 => Ok(AdminResource::System),
            6 => Ok(AdminResource::Roles),
            7 => Ok(AdminResource::Audit),
            8 => Ok(AdminResource::AccessPolicy),
            9 => Ok(AdminResource::Company),
            10 => Ok(AdminResource::IpRange),
            11 => Ok(AdminResource::Router),
            12 => Ok(AdminResource::VmCustomPricing),
            13 => Ok(AdminResource::HostRegion),
            14 => Ok(AdminResource::VmOsImage),
            15 => Ok(AdminResource::VmPayment),
            16 => Ok(AdminResource::VmTemplate),
            17 => Ok(AdminResource::Subscriptions),
            18 => Ok(AdminResource::SubscriptionLineItems),
            19 => Ok(AdminResource::SubscriptionPayments),
            20 => Ok(AdminResource::IpSpace),
            21 => Ok(AdminResource::PaymentMethodConfig),
            22 => Ok(AdminResource::DnsServer),
            23 => Ok(AdminResource::UserPaymentMethod),
            24 => Ok(AdminResource::ResourceCost),
            25 => Ok(AdminResource::Referral),
            26 => Ok(AdminResource::App),
            27 => Ok(AdminResource::AppDeployment),
            28 => Ok(AdminResource::MarketplaceNode),
            29 => Ok(AdminResource::MarketplaceOperator),
            30 => Ok(AdminResource::SupportAgent),
            31 => Ok(AdminResource::Discount),
            32 => Ok(AdminResource::VpnService),
            33 => Ok(AdminResource::VpnSubscription),
            34 => Ok(AdminResource::AccountCredit),
            35 => Ok(AdminResource::Abuse),
            36 => Ok(AdminResource::VmAddonPrice),
            37 => Ok(AdminResource::IpOrder),
            38 => Ok(AdminResource::Sanctions),
            _ => Err(anyhow!("unknown admin resource value: {}", value)),
        }
    }
}

impl AdminResource {
    /// Get all available admin resources
    pub fn all() -> Vec<AdminResource> {
        vec![
            AdminResource::Users,
            AdminResource::VirtualMachines,
            AdminResource::Hosts,
            AdminResource::Payments,
            AdminResource::Analytics,
            AdminResource::System,
            AdminResource::Roles,
            AdminResource::Audit,
            AdminResource::AccessPolicy,
            AdminResource::Company,
            AdminResource::IpRange,
            AdminResource::Router,
            AdminResource::VmCustomPricing,
            AdminResource::HostRegion,
            AdminResource::VmOsImage,
            AdminResource::VmPayment,
            AdminResource::VmTemplate,
            AdminResource::Subscriptions,
            AdminResource::SubscriptionLineItems,
            AdminResource::SubscriptionPayments,
            AdminResource::IpSpace,
            AdminResource::PaymentMethodConfig,
            AdminResource::DnsServer,
            AdminResource::UserPaymentMethod,
            AdminResource::ResourceCost,
            AdminResource::Referral,
            AdminResource::App,
            AdminResource::AppDeployment,
            AdminResource::MarketplaceNode,
            AdminResource::MarketplaceOperator,
            AdminResource::SupportAgent,
            AdminResource::Discount,
            AdminResource::VpnService,
            AdminResource::VpnSubscription,
            AdminResource::AccountCredit,
            AdminResource::Abuse,
            AdminResource::VmAddonPrice,
            AdminResource::IpOrder,
            AdminResource::Sanctions,
        ]
    }
}

impl Display for AdminAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminAction::Create => write!(f, "create"),
            AdminAction::View => write!(f, "view"),
            AdminAction::Update => write!(f, "update"),
            AdminAction::Delete => write!(f, "delete"),
            AdminAction::BulkUpdate => write!(f, "bulk_update"),
        }
    }
}

impl FromStr for AdminAction {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "create" => Ok(AdminAction::Create),
            "view" | "read" | "list" => Ok(AdminAction::View),
            "update" | "edit" => Ok(AdminAction::Update),
            "delete" | "remove" => Ok(AdminAction::Delete),
            "bulk_update" | "bulk" => Ok(AdminAction::BulkUpdate),
            _ => Err(anyhow!("unknown admin action: {}", s)),
        }
    }
}

impl TryFrom<u16> for AdminAction {
    type Error = anyhow::Error;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(AdminAction::Create),
            1 => Ok(AdminAction::View),
            2 => Ok(AdminAction::Update),
            3 => Ok(AdminAction::Delete),
            4 => Ok(AdminAction::BulkUpdate),
            _ => Err(anyhow!("unknown admin action value: {}", value)),
        }
    }
}

impl AdminAction {
    /// Get all available admin actions
    pub fn all() -> Vec<AdminAction> {
        vec![
            AdminAction::Create,
            AdminAction::View,
            AdminAction::Update,
            AdminAction::Delete,
            AdminAction::BulkUpdate,
        ]
    }
}

// ============================================================================
// Subscription Billing System - Recurring services (LIR, ASN, etc.)
// ============================================================================

#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PaymentStatus {
    #[default]
    Pending = 0,
    Collecting = 1,
    Credited = 2,
}

/// Subscription payment type (Purchase or Renewal)
#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[repr(u16)]
pub enum SubscriptionPaymentType {
    /// Initial purchase including setup fees
    #[default]
    Purchase = 0,
    /// Recurring renewal payment
    Renewal = 1,
    /// VM upgrade payment
    Upgrade = 2,
    /// Money returned to the customer.
    ///
    /// Recorded as an ordinary paid row so it keeps the frozen `rate`, `tax`
    /// and place-of-supply of the payment it reverses (see
    /// `refunded_payment_id`), but its `amount`/`tax` are a **magnitude to
    /// subtract**: the columns are `BIGINT UNSIGNED`, so the sign lives in the
    /// type rather than the value. Every aggregation over payments has to
    /// branch on [`SubscriptionPaymentType::is_refund`] — see
    /// [`SubscriptionPaymentType::signum`].
    Refund = 3,
    AddonChange = 4,
}

impl SubscriptionPaymentType {
    /// Whether this row returns money to the customer rather than collecting it.
    pub fn is_refund(&self) -> bool {
        matches!(self, SubscriptionPaymentType::Refund)
    }

    /// The sign this row's `amount`/`tax` carry when summed into earnings:
    /// `-1` for a refund, `+1` for everything else.
    ///
    /// Aggregating payments without this overstates revenue and VAT by the
    /// full refunded amount, because the stored values are unsigned.
    pub fn signum(&self) -> i64 {
        if self.is_refund() { -1 } else { 1 }
    }
}

/// Who initiated a payment: the customer, or the worker renewing on their behalf.
///
/// An NWC auto-renewal settles a Lightning invoice indistinguishably from a
/// customer paying one by hand, so the payment row cannot be classified after
/// the fact — only the initiator knows. `None` on the column means the payment
/// predates this being recorded and is genuinely unknown; it must never be
/// folded into either bucket when reporting.
#[derive(Type, Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RenewalSource {
    /// The customer paid: checkout, invoice scan, dashboard renew button.
    #[default]
    Manual = 0,
    /// The worker charged a saved payment method in the expiry lead window.
    Auto = 1,
}

impl Display for RenewalSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            RenewalSource::Manual => write!(f, "Manual"),
            RenewalSource::Auto => write!(f, "Auto"),
        }
    }
}

impl Display for SubscriptionPaymentType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            SubscriptionPaymentType::Purchase => write!(f, "Purchase"),
            SubscriptionPaymentType::Renewal => write!(f, "Renewal"),
            SubscriptionPaymentType::Upgrade => write!(f, "Upgrade"),
            SubscriptionPaymentType::Refund => write!(f, "Refund"),
            SubscriptionPaymentType::AddonChange => write!(f, "AddonChange"),
        }
    }
}

/// Subscription for a recurring service
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct Subscription {
    pub id: u64,
    pub user_id: u64,
    pub company_id: u64,
    pub name: String,
    pub description: Option<String>,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub is_active: bool,
    /// Whether the initial setup (purchase) payment has been confirmed.
    /// Used to determine if setup fees apply on the next renewal invoice.
    pub is_setup: bool,
    pub currency: String,
    /// Number of intervals per billing cycle (e.g. 1 for "every 1 month")
    pub interval_amount: u64,
    /// Interval unit (Day, Month, Year)
    pub interval_type: IntervalType,
    pub setup_fee: u64,
    pub auto_renewal_enabled: bool,
    pub external_id: Option<String>,
}

/// Where a subscription stands in its billing lifecycle (issue #253).
///
/// The distinction the customer-facing client needs: **unpaid** asks for a
/// first payment, **expired** asks for a renewal, and neither is a workload the
/// customer stopped. Without it a never-paid deployment and a stopped one are
/// indistinguishable once the operator has written back its status, so the one
/// screen that should ask for money offers a Start button instead.
///
/// Derived here, on the model, because two crates decide it from the same two
/// columns and must not drift: `lnvps_api` reports it, and the operator gates
/// the workload on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingState {
    /// The initial purchase payment has never been confirmed (`is_setup = 0`).
    Unpaid,
    /// Paid and within its period.
    Active,
    /// Was paid, and `expires` has passed.
    Expired,
}

impl Display for BillingState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            BillingState::Unpaid => write!(f, "unpaid"),
            BillingState::Active => write!(f, "active"),
            BillingState::Expired => write!(f, "expired"),
        }
    }
}

impl Subscription {
    /// This subscription's [`BillingState`] at `now`.
    ///
    /// `is_setup` is checked before `expires`: a subscription that was never
    /// paid for is unpaid whatever its expiry says, and reporting it as
    /// "expired" would ask the customer to renew something they never bought.
    /// A `None` expiry never expires.
    pub fn billing_state(&self, now: DateTime<Utc>) -> BillingState {
        if !self.is_setup {
            return BillingState::Unpaid;
        }
        if self.expires.map(|e| e < now).unwrap_or(false) {
            return BillingState::Expired;
        }
        BillingState::Active
    }
}

/// What a line item bills for, and therefore which product table owns it.
///
/// This belongs to the **line item**, not to the subscription: a subscription
/// has no type of its own, which is what lets one carry a VM and a VPN on a
/// single renewal date and a single payment.
///
/// The column it is stored in is `subscription_line_item.subscription_type`,
/// which is a misnomer inherited from `20260130000001_subscription_line_item_type.sql`
/// (whose own filename, and whose `idx_line_item_type` index, say line item).
/// The column keeps that name because renaming it buys nothing and would mean a
/// migration plus a coordinated deploy across every crate that writes billing
/// SQL by hand.
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum LineItemType {
    IpRange = 0,       // IP range allocation/LIR services
    AsnSponsoring = 1, // ASN sponsoring services
    DnsHosting = 2,    // DNS hosting services
    Vps = 3,           // VM (links to vm table via vm.subscription_line_item_id)
    App = 4, // Managed app deployment (links via app_deployment.subscription_line_item_id)
    /// A consumer VPN plan (links via `vpn_subscription.subscription_line_item_id`).
    Vpn = 6,
    /// One-off marketplace node listing fee (links via
    /// `marketplace_node.subscription_line_item_id`).
    ///
    /// Unlike every other variant this bills nothing recurring: the line item
    /// carries a `setup_amount` and an `amount` of zero, so the subscription
    /// never renews and never expires. See `subscription_payment_paid`.
    MarketplaceNodeFee = 5,
    VmAddon = 7,
}

impl Display for LineItemType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            LineItemType::IpRange => write!(f, "IP Range"),
            LineItemType::AsnSponsoring => write!(f, "ASN Sponsoring"),
            LineItemType::DnsHosting => write!(f, "DNS Hosting"),
            LineItemType::Vps => write!(f, "VPS"),
            LineItemType::App => write!(f, "App"),
            LineItemType::Vpn => write!(f, "VPN"),
            LineItemType::MarketplaceNodeFee => write!(f, "Marketplace Node Fee"),
            LineItemType::VmAddon => write!(f, "VM Add-on"),
        }
    }
}

/// Line item within a subscription
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct SubscriptionLineItem {
    pub id: u64,
    pub subscription_id: u64,
    /// What this line item bills for, and therefore which product table owns
    /// it. Named for its column, which is misnamed; see [`LineItemType`].
    pub subscription_type: LineItemType,
    pub name: String,
    pub description: Option<String>,
    pub amount: u64,
    pub setup_amount: u64,
    /// Upgrade bookkeeping for this line item, serialized as JSON.
    ///
    /// This stores upgrade configuration only (e.g. `UpgradeConfig` —
    /// `new_cpu` / `new_memory` / `new_disk`) recorded when a VM's specs are
    /// changed. It is NOT a link to the resource this line item bills for:
    /// the linked resource is resolved from [`LineItemType`] via the
    /// back-reference tables (`vm.subscription_line_item_id`,
    /// `ip_range_subscription.subscription_line_item_id`, ...), never by
    /// parsing this column.
    pub configuration: Option<serde_json::Value>,
    /// When this line item stopped billing on its own (its resource was
    /// deleted while the subscription carries other products). `None` while
    /// active. Renewals skip deactivated items.
    #[serde(default)]
    pub deactivated_at: Option<DateTime<Utc>>,
    /// The line item this one is an add-on to (e.g. paid snapshots on a VM's
    /// line item). An add-on stops billing, and is refunded, together with its
    /// parent. `None` for a standalone product.
    #[serde(default)]
    pub parent_line_item_id: Option<u64>,
}

impl SubscriptionLineItem {
    pub fn is_active(&self) -> bool {
        self.deactivated_at.is_none()
    }

    /// The ids of `root` and every add-on below it in `items` (add-ons of
    /// add-ons included), i.e. everything that stops when `root`'s resource is
    /// deleted. A cycle in `parent_line_item_id` cannot loop: each id is
    /// visited once.
    pub fn with_addons(items: &[SubscriptionLineItem], root: u64) -> Vec<u64> {
        let mut out = vec![root];
        let mut i = 0;
        while i < out.len() {
            let parent = out[i];
            for li in items {
                if li.parent_line_item_id == Some(parent) && !out.contains(&li.id) {
                    out.push(li.id);
                }
            }
            i += 1;
        }
        out
    }
}

/// Subscription payment
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct SubscriptionPayment {
    pub id: Vec<u8>,
    pub subscription_id: u64,
    pub user_id: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub amount: u64,
    pub currency: String,
    pub payment_method: PaymentMethod,
    pub payment_type: SubscriptionPaymentType,
    pub external_data: EncryptedString,
    pub external_id: Option<String>,
    pub is_paid: bool,
    pub rate: f32,
    /// Number of seconds this payment adds to subscription expiry
    pub time_value: Option<u64>,
    /// JSON metadata (e.g. upgrade parameters)
    pub metadata: Option<serde_json::Value>,
    pub tax: u64,
    pub processing_fee: u64,
    /// Timestamp when the payment was completed
    pub paid_at: Option<DateTime<Utc>>,
    /// Summary VAT rate (%) when the breakdown is uniform; `None` if the payment
    /// mixes rates across line items (see `tax_breakdown`).
    #[sqlx(default)]
    pub tax_rate: Option<f32>,
    /// Summary place-of-supply country (ISO alpha-3) when uniform; `None` if mixed.
    #[sqlx(default)]
    pub tax_country_code: Option<String>,
    /// Summary treatment (see `TaxTreatment`) when uniform; `None` if mixed.
    #[sqlx(default)]
    pub tax_treatment: Option<String>,
    /// Evidence used for the determination (declared/geo country, VAT number),
    /// as JSON, frozen at sale time. Uniform per payment (one customer).
    #[sqlx(default)]
    pub tax_evidence: Option<serde_json::Value>,
    /// Authoritative per-line-item VAT breakdown (JSON array), frozen at sale
    /// time. Losslessly records payments that mix rates/treatments.
    #[sqlx(default)]
    pub tax_breakdown: Option<serde_json::Value>,
    /// For a [`SubscriptionPaymentType::Refund`] row, the payment it reverses.
    ///
    /// A refund is always recorded against a specific payment so its `rate`,
    /// `tax` and place-of-supply are the ones frozen at that sale rather than
    /// recomputed at today's rates — VAT is owed on what was charged, not on
    /// what the same service would cost now. `None` on every other row.
    #[sqlx(default)]
    pub refunded_payment_id: Option<Vec<u8>>,
    /// Who initiated this payment. `None` for rows created before this was
    /// recorded (and for rows where it is not meaningful); see
    /// [`RenewalSource`].
    #[sqlx(default)]
    pub renewal_source: Option<RenewalSource>,
    #[sqlx(default)]
    pub status: PaymentStatus,
}

/// One subscription due to renew, with everything needed to say whether it
/// *can* renew itself.
///
/// `auto_renewal_enabled` alone does not predict renewal: the worker also
/// requires an enabled saved payment method, so a subscription with the flag on
/// and no method silently falls through to a manual expiry warning (see the
/// expiry lead window in the worker). Both are reported so the gap is visible
/// rather than assumed.
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct SubscriptionRenewalOutlook {
    pub subscription_id: u64,
    pub user_id: u64,
    pub company_id: u64,
    pub expires: DateTime<Utc>,
    pub auto_renewal_enabled: bool,
    /// Whether the user has at least one enabled saved payment method.
    pub has_payment_method: bool,
    /// Region of the subscription's VM, when it has one.
    pub region_id: Option<u64>,
    pub is_active: bool,
    /// Whether the first (purchase) payment was ever confirmed. A subscription
    /// that expired without this is an abandoned signup, not a lost customer.
    pub is_setup: bool,
}

/// One subscription reduced to what a retention cohort needs: when it started
/// paying, and how far it is paid through.
///
/// `expires` advances on every renewal and stops moving when the customer
/// leaves, so it *is* the paid-through date — including for subscriptions that
/// have already lapsed. That makes retention computable without replaying
/// payment history, and it handles annual billing correctly, where "renewed
/// this month" would report a healthy yearly subscription as churned eleven
/// months out of twelve.
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct SubscriptionCohortRow {
    pub subscription_id: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub region_id: Option<u64>,
}

/// Subscription payment with company info (for admin views and time-series reporting)
#[derive(FromRow, Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubscriptionPaymentWithCompany {
    pub id: Vec<u8>,
    pub subscription_id: u64,
    pub user_id: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub amount: u64,
    pub currency: String,
    pub payment_method: PaymentMethod,
    pub payment_type: SubscriptionPaymentType,
    pub external_data: EncryptedString,
    pub external_id: Option<String>,
    pub is_paid: bool,
    pub rate: f32,
    /// Number of seconds this payment adds to subscription expiry
    pub time_value: Option<u64>,
    /// JSON metadata (e.g. upgrade parameters)
    pub metadata: Option<serde_json::Value>,
    pub tax: u64,
    pub processing_fee: u64,
    /// Timestamp when the payment was completed
    pub paid_at: Option<DateTime<Utc>>,
    /// Summary VAT rate (%) when uniform; `None` if mixed (see `tax_breakdown`).
    #[sqlx(default)]
    pub tax_rate: Option<f32>,
    /// Summary place-of-supply country (ISO alpha-3) when uniform; `None` if mixed.
    #[sqlx(default)]
    pub tax_country_code: Option<String>,
    /// Summary treatment (see `TaxTreatment`) when uniform; `None` if mixed.
    #[sqlx(default)]
    pub tax_treatment: Option<String>,
    /// Evidence used for the determination, as JSON, frozen at sale time.
    #[sqlx(default)]
    pub tax_evidence: Option<serde_json::Value>,
    /// Authoritative per-line-item VAT breakdown (JSON array), frozen at sale time.
    #[sqlx(default)]
    pub tax_breakdown: Option<serde_json::Value>,
    /// For a [`SubscriptionPaymentType::Refund`] row, the payment it reverses.
    #[sqlx(default)]
    pub refunded_payment_id: Option<Vec<u8>>,
    /// Who initiated the payment; `None` for rows predating the column.
    #[sqlx(default)]
    pub renewal_source: Option<RenewalSource>,
    // Company information
    pub company_id: u64,
    pub company_name: String,
    pub company_base_currency: String,
    // VM information (NULL for non-VM subscriptions)
    pub vm_id: Option<u64>,
    // Host information
    pub host_id: Option<u64>,
    pub host_name: Option<String>,
    // Region information
    pub region_id: Option<u64>,
    pub region_name: Option<String>,
    #[sqlx(default)]
    pub user_country_code: Option<String>,
    #[sqlx(default)]
    pub user_geo_country_code: Option<String>,
    #[sqlx(default)]
    pub user_billing_tax_id: Option<String>,
}

#[derive(FromRow, Clone, Debug)]
pub struct DeletedVm {
    #[sqlx(flatten)]
    pub vm: Vm,
    pub deleted_at: DateTime<Utc>,
    pub delete_reason: Option<String>,
}

#[derive(FromRow, Clone, Debug)]
pub struct PaidSubscriptionPayment {
    #[sqlx(flatten)]
    pub payment: SubscriptionPayment,
    pub subscription_name: String,
    pub company_base_currency: String,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct PaymentTotal {
    pub currency: String,
    pub payment_type: SubscriptionPaymentType,
    pub count: u64,
    pub amount: u64,
    pub tax: u64,
}

/// Internet Registry - Regional Internet Registry
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u16)]
pub enum InternetRegistry {
    ARIN = 0,    // American Registry for Internet Numbers
    RIPE = 1,    // Réseaux IP Européens Network Coordination Centre
    APNIC = 2,   // Asia-Pacific Network Information Centre
    LACNIC = 3,  // Latin America and Caribbean Network Information Centre
    AFRINIC = 4, // African Network Information Centre
}

impl Display for InternetRegistry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            InternetRegistry::ARIN => write!(f, "ARIN"),
            InternetRegistry::RIPE => write!(f, "RIPE"),
            InternetRegistry::APNIC => write!(f, "APNIC"),
            InternetRegistry::LACNIC => write!(f, "LACNIC"),
            InternetRegistry::AFRINIC => write!(f, "AFRINIC"),
        }
    }
}

impl InternetRegistry {
    /// Get the minimum IPv4 prefix size that can be announced in BGP for this RIR
    /// Based on industry-standard minimum announcement sizes
    pub fn min_ipv4_prefix_size(&self) -> u16 {
        match self {
            InternetRegistry::ARIN => 24,    // /24 minimum
            InternetRegistry::RIPE => 24,    // /24 minimum
            InternetRegistry::APNIC => 24,   // /24 minimum
            InternetRegistry::LACNIC => 24,  // /24 minimum
            InternetRegistry::AFRINIC => 24, // /24 minimum
        }
    }

    /// Get the minimum IPv6 prefix size that can be announced in BGP for this RIR
    /// Based on industry-standard minimum announcement sizes
    pub fn min_ipv6_prefix_size(&self) -> u16 {
        match self {
            InternetRegistry::ARIN => 48, // /48 minimum (though /32 is more common for allocations)
            InternetRegistry::RIPE => 48, // /48 minimum
            InternetRegistry::APNIC => 48, // /48 minimum
            InternetRegistry::LACNIC => 48, // /48 minimum
            InternetRegistry::AFRINIC => 48, // /48 minimum
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_onchain_receive_address_per_method() {
        let payment = |method, data: &str| SubscriptionPayment {
            id: vec![1; 32],
            subscription_id: 1,
            user_id: 1,
            created: Utc::now(),
            expires: Utc::now(),
            amount: 1000,
            currency: "BTC".to_string(),
            payment_method: method,
            payment_type: SubscriptionPaymentType::Purchase,
            external_data: data.into(),
            external_id: None,
            is_paid: false,
            rate: 1.0,
            time_value: None,
            metadata: None,
            tax: 0,
            processing_fee: 0,
            paid_at: None,
            tax_rate: None,
            tax_country_code: None,
            tax_treatment: None,
            tax_evidence: None,
            tax_breakdown: None,
            refunded_payment_id: None,
            status: Default::default(),
            renewal_source: None,
        };
        assert_eq!(
            payment(PaymentMethod::OnChain, "bc1qours").onchain_receive_address(),
            Some("bc1qours".to_string())
        );
        assert_eq!(
            payment(
                PaymentMethod::FixedFloat,
                r#"{"deposit_address":"ltc1q","receive_address":"bc1qswap"}"#
            )
            .onchain_receive_address(),
            Some("bc1qswap".to_string())
        );
        assert_eq!(
            payment(PaymentMethod::FixedFloat, "not json").onchain_receive_address(),
            None
        );
        assert_eq!(
            payment(PaymentMethod::OnChain, "").onchain_receive_address(),
            None
        );
        assert_eq!(
            payment(PaymentMethod::Lightning, "lnbc1").onchain_receive_address(),
            None
        );
        assert_eq!(onchain_address_hash("bc1qours").len(), 32);
        assert_ne!(onchain_address_hash("a"), onchain_address_hash("b"));
    }

    /// The backup enums are rendered into API responses and log lines, and
    /// their numeric values are the stored column, so both are pinned.
    #[test]
    fn test_app_backup_enum_rendering() {
        assert_eq!(AppBackupMethod::Command.to_string(), "command");
        assert_eq!(AppBackupMethod::Volume.to_string(), "volume");
        assert_eq!(AppBackupMethod::Exec.to_string(), "exec");
        assert_eq!(AppBackupState::Pending.to_string(), "pending");
        assert_eq!(AppBackupState::Running.to_string(), "running");
        assert_eq!(AppBackupState::Completed.to_string(), "completed");
        assert_eq!(AppBackupState::Failed.to_string(), "failed");
        assert_eq!(AppBackupMethod::default(), AppBackupMethod::Command);
        assert_eq!(AppBackupState::default(), AppBackupState::Pending);
        assert_eq!(AppBackupMethod::Volume as u8, 1);
        assert_eq!(AppBackupState::Failed as u8, 3);
    }

    /// A subscription's billing state is what the customer API reports and what
    /// the operator gates on, so the three cases have to be exactly the two
    /// columns and nothing else (issue #253).
    #[test]
    fn test_subscription_billing_state() {
        let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let sub = |is_setup: bool, expires: Option<i64>| Subscription {
            id: 1,
            user_id: 1,
            company_id: 1,
            name: "s".to_string(),
            description: None,
            created: now,
            expires: expires.map(|t| DateTime::<Utc>::from_timestamp(t, 0).unwrap()),
            is_active: true,
            is_setup,
            currency: "USD".to_string(),
            interval_amount: 1,
            interval_type: IntervalType::Month,
            setup_fee: 0,
            auto_renewal_enabled: false,
            external_id: None,
        };

        // Never paid for.
        assert_eq!(
            sub(false, None).billing_state(now),
            BillingState::Unpaid,
            "is_setup = 0 is unpaid"
        );
        // Paid, no expiry, or expiry ahead.
        assert_eq!(sub(true, None).billing_state(now), BillingState::Active);
        assert_eq!(
            sub(true, Some(1_800_000_001)).billing_state(now),
            BillingState::Active
        );
        // The boundary is exclusive: a subscription expiring exactly now is
        // still active, matching the operator's gate.
        assert_eq!(
            sub(true, Some(1_800_000_000)).billing_state(now),
            BillingState::Active
        );
        // Paid, then lapsed.
        assert_eq!(
            sub(true, Some(1_799_999_999)).billing_state(now),
            BillingState::Expired
        );
        // Never paid *and* past its expiry is unpaid, not expired: "expired"
        // asks the customer to renew something they never bought.
        assert_eq!(
            sub(false, Some(1_799_999_999)).billing_state(now),
            BillingState::Unpaid
        );

        // The wire values the client matches on.
        assert_eq!(BillingState::Unpaid.to_string(), "unpaid");
        assert_eq!(BillingState::Active.to_string(), "active");
        assert_eq!(BillingState::Expired.to_string(), "expired");
    }

    #[test]
    fn test_os_distribution_from_str_and_display() {
        let all = [
            ("ubuntu", OsDistribution::Ubuntu, "Ubuntu"),
            ("debian", OsDistribution::Debian, "Debian"),
            ("centos", OsDistribution::CentOS, "CentOs"),
            ("fedora", OsDistribution::Fedora, "Fedora"),
            ("freebsd", OsDistribution::FreeBSD, "FreeBSD"),
            ("opensuse", OsDistribution::OpenSUSE, "OpenSuse"),
            ("archlinux", OsDistribution::ArchLinux, "Arch Linux"),
            (
                "redhatenterprise",
                OsDistribution::RedHatEnterprise,
                "Red Hat Enterprise",
            ),
            ("almalinux", OsDistribution::AlmaLinux, "AlmaLinux"),
            ("rockylinux", OsDistribution::RockyLinux, "Rocky Linux"),
            ("alpine", OsDistribution::Alpine, "Alpine"),
            ("nixos", OsDistribution::NixOS, "NixOS"),
            ("openbsd", OsDistribution::OpenBSD, "OpenBSD"),
            ("netbsd", OsDistribution::NetBSD, "NetBSD"),
            ("gentoo", OsDistribution::Gentoo, "Gentoo"),
            ("voidlinux", OsDistribution::VoidLinux, "Void Linux"),
        ];
        for (s, d, display) in all {
            assert_eq!(OsDistribution::from_str(s).unwrap(), d);
            // Case-insensitive
            assert_eq!(OsDistribution::from_str(&s.to_uppercase()).unwrap(), d);
            assert_eq!(d.to_string(), display);
        }
        assert!(OsDistribution::from_str("templeos").is_err());
    }

    fn os_image(url: &str) -> VmOsImage {
        VmOsImage {
            id: 1,
            distribution: OsDistribution::Ubuntu,
            flavour: "server".to_string(),
            version: "24.04".to_string(),
            enabled: true,
            release_date: Utc::now(),
            url: url.to_string(),
            cpu_arch: CpuArch::X86_64,
            default_username: None,
            sha2: None,
            sha2_url: None,
            encrypted: false,
        }
    }

    #[test]
    fn test_os_image_compression_and_filename() {
        // Uncompressed images
        let img = os_image("https://example.com/images/foo.qcow2");
        assert_eq!(img.compression(), None);
        assert_eq!(img.url_filename().unwrap(), "foo.qcow2");
        assert_eq!(img.filename().unwrap(), "foo.img");

        let img = os_image("https://example.com/images/foo.img");
        assert_eq!(img.compression(), None);
        assert_eq!(img.filename().unwrap(), "foo.img");

        // Compressed images: every supported extension is detected and stripped
        for ext in OS_IMAGE_COMPRESSION_EXTENSIONS {
            let img = os_image(&format!("https://example.com/images/foo.qcow2.{ext}"));
            assert_eq!(img.compression().as_deref(), Some(*ext));
            assert_eq!(img.url_filename().unwrap(), format!("foo.qcow2.{ext}"));
            assert_eq!(img.filename().unwrap(), "foo.img");
        }

        // Uppercase extension is normalised
        let img = os_image("https://example.com/images/foo.qcow2.XZ");
        assert_eq!(img.compression().as_deref(), Some("xz"));
        assert_eq!(img.filename().unwrap(), "foo.img");

        // Unknown extension is not treated as compression
        let img = os_image("https://example.com/images/foo.raw");
        assert_eq!(img.compression(), None);
        assert_eq!(img.filename().unwrap(), "foo.img");
    }

    /// The interface name is derived, prefixed and unique by construction: a
    /// route server also carries interfaces LNVPS did not configure, and a
    /// managed one must never be confused with, or clobber, one of those.
    #[test]
    fn test_tunnel_pool_interface_name_is_derived_and_prefixed() {
        let pool = TunnelPool {
            id: 7,
            ..Default::default()
        };
        assert_eq!(pool.interface(), "wgln7");

        // Distinct ids give distinct names, on any router — which is what
        // removes the chance of an admin naming two pools the same thing.
        let other = TunnelPool {
            id: 8,
            ..Default::default()
        };
        assert_ne!(pool.interface(), other.interface());

        // Interface names are capped at 15 characters by the kernel, so the
        // prefix has to leave room for a realistic id.
        let big = TunnelPool {
            id: 99_999_999_999,
            ..Default::default()
        };
        assert!(big.interface().len() <= 15, "{}", big.interface());
    }

    /// The endpoint is derived from the socket, so what a peer is told to dial
    /// cannot disagree with what was configured. IPv6 is bracketed, which a
    /// naive join gets wrong.
    #[test]
    fn test_tunnel_pool_endpoint_is_derived() {
        let v4 = TunnelPool {
            listen_addr: "192.0.2.1".to_string(),
            listen_port: 51820,
            ..Default::default()
        };
        assert_eq!(v4.endpoint(), "192.0.2.1:51820");

        let host = TunnelPool {
            listen_addr: "rs1.example.com".to_string(),
            listen_port: 51821,
            ..Default::default()
        };
        assert_eq!(host.endpoint(), "rs1.example.com:51821");

        let v6 = TunnelPool {
            listen_addr: "2a01:db8::1".to_string(),
            listen_port: 51820,
            ..Default::default()
        };
        assert_eq!(v6.endpoint(), "[2a01:db8::1]:51820");
    }

    /// A device has no resolver of its own behind the route server's NAT, so a
    /// config with no `DNS` line leaks every lookup around the tunnel. The
    /// stored value is a list, and an empty one has to be distinguishable from
    /// a blank line, which `wg-quick` rejects.
    #[test]
    fn test_vpn_service_dns_servers() {
        let none = VpnService::default();
        assert!(none.dns_servers().is_empty());

        let one = VpnService {
            dns: Some("10.64.0.1".to_string()),
            ..Default::default()
        };
        assert_eq!(one.dns_servers(), vec!["10.64.0.1".to_string()]);

        // Whitespace around a separator is an admin typing a list, not a
        // resolver named " 2a01:db8::1".
        let many = VpnService {
            dns: Some("10.64.0.1, 2a01:db8::1".to_string()),
            ..Default::default()
        };
        assert_eq!(
            many.dns_servers(),
            vec!["10.64.0.1".to_string(), "2a01:db8::1".to_string()]
        );

        // A trailing separator must not produce an empty resolver.
        let trailing = VpnService {
            dns: Some("10.64.0.1,".to_string()),
            ..Default::default()
        };
        assert_eq!(trailing.dns_servers(), vec!["10.64.0.1".to_string()]);
    }

    #[test]
    fn test_marketplace_node_status_roundtrip() {
        for (text, status) in [
            ("pending", MarketplaceNodeStatus::Pending),
            ("approved", MarketplaceNodeStatus::Approved),
            ("suspended", MarketplaceNodeStatus::Suspended),
            ("draining", MarketplaceNodeStatus::Draining),
        ] {
            assert_eq!(MarketplaceNodeStatus::from_str(text).unwrap(), status);
            assert_eq!(status.to_string(), text);
        }
        assert_eq!(
            MarketplaceNodeStatus::from_str(" APPROVED ").unwrap(),
            MarketplaceNodeStatus::Approved
        );
        assert!(MarketplaceNodeStatus::from_str("online").is_err());
        // The stored discriminants are an on-disk format: changing one
        // silently reinterprets every existing row.
        assert_eq!(MarketplaceNodeStatus::Pending as u16, 0);
        assert_eq!(MarketplaceNodeStatus::Approved as u16, 1);
        assert_eq!(MarketplaceNodeStatus::Suspended as u16, 2);
        assert_eq!(MarketplaceNodeStatus::Draining as u16, 3);
        // A node is pending until somebody approves it.
        assert_eq!(
            MarketplaceNodeStatus::default(),
            MarketplaceNodeStatus::Pending
        );
    }

    #[test]
    fn test_only_approved_nodes_accept_placement() {
        assert!(MarketplaceNodeStatus::Approved.accepts_placement());
        // Everything else must be ineligible — including any status added
        // later, which is why this is a match on the whole set rather than
        // three hand-written negatives.
        for status in [
            MarketplaceNodeStatus::Pending,
            MarketplaceNodeStatus::Suspended,
            MarketplaceNodeStatus::Draining,
        ] {
            assert!(
                !status.accepts_placement(),
                "{status} must not accept new VMs"
            );
        }
    }

    #[test]
    fn test_marketplace_trust_tier_roundtrip() {
        for (text, tier) in [
            ("untrusted", MarketplaceTrustTier::Untrusted),
            ("verified", MarketplaceTrustTier::Verified),
            ("partner", MarketplaceTrustTier::Partner),
        ] {
            assert_eq!(MarketplaceTrustTier::from_str(text).unwrap(), tier);
            assert_eq!(tier.to_string(), text);
        }
        assert!(MarketplaceTrustTier::from_str("trusted").is_err());
        assert_eq!(MarketplaceTrustTier::Untrusted as u16, 0);
        assert_eq!(MarketplaceTrustTier::Verified as u16, 1);
        assert_eq!(MarketplaceTrustTier::Partner as u16, 2);
        // An unspecified operator gets the least trust, not the most.
        assert_eq!(
            MarketplaceTrustTier::default(),
            MarketplaceTrustTier::Untrusted
        );
        // Ordering is meaningful: policy is written as "at least tier X".
        assert!(MarketplaceTrustTier::Partner > MarketplaceTrustTier::Verified);
        assert!(MarketplaceTrustTier::Verified > MarketplaceTrustTier::Untrusted);
    }

    #[test]
    fn test_vm_host_kind_marketplace_node() {
        assert_eq!(VmHostKind::MarketplaceNode.to_string(), "marketplace_node");
        // Appended after LibVirt so existing rows keep their meaning.
        assert_eq!(VmHostKind::Proxmox as u16, 0);
        assert_eq!(VmHostKind::LibVirt as u16, 1);
        assert_eq!(VmHostKind::MarketplaceNode as u16, 2);
    }

    #[test]
    fn test_referral_payout_mode_alias_is_the_shared_type() {
        // Marketplace payouts reuse the referral rails. The alias exists so the
        // rename did not churn 85 call sites; it must stay the *same* type, or
        // the two payout ledgers would drift apart.
        let mode: PayoutMode = ReferralPayoutMode::OnChain;
        assert_eq!(mode, PayoutMode::OnChain);
        assert_eq!(
            PayoutMode::from_str("nwc").unwrap(),
            ReferralPayoutMode::Nwc
        );
    }

    #[test]
    fn test_referral_payout_mode_roundtrip() {
        for (s, m) in [
            ("lightning_address", ReferralPayoutMode::LightningAddress),
            ("nwc", ReferralPayoutMode::Nwc),
            ("account_credit", ReferralPayoutMode::AccountCredit),
            ("on_chain", ReferralPayoutMode::OnChain),
        ] {
            assert_eq!(ReferralPayoutMode::from_str(s).unwrap(), m);
            assert_eq!(m.to_string(), s);
        }
        // Aliases + case-insensitivity
        assert_eq!(
            ReferralPayoutMode::from_str("NWC").unwrap(),
            ReferralPayoutMode::Nwc
        );
        assert_eq!(
            ReferralPayoutMode::from_str("onchain").unwrap(),
            ReferralPayoutMode::OnChain
        );
        assert_eq!(
            ReferralPayoutMode::from_str("lightning").unwrap(),
            ReferralPayoutMode::LightningAddress
        );
        assert!(ReferralPayoutMode::from_str("bogus").is_err());
        assert_eq!(
            ReferralPayoutMode::default(),
            ReferralPayoutMode::LightningAddress
        );
    }

    #[test]
    fn test_referral_cost_usage_commission() {
        let mut u = ReferralCostUsage {
            vm_id: 1,
            ref_code: "X".to_string(),
            created: Utc::now(),
            amount: 10_000,
            currency: "EUR".to_string(),
            rate: 1.0,
            base_currency: "EUR".to_string(),
            effective_rate: 10.0,
            ..Default::default()
        };
        // 10% of 10_000 = 1_000
        assert_eq!(u.commission(), 1_000);
        // 0% disables commission
        u.effective_rate = 0.0;
        assert_eq!(u.commission(), 0);
        // Floored (2.5% of 101 = 2.525 -> 2)
        u.amount = 101;
        u.effective_rate = 2.5;
        assert_eq!(u.commission(), 2);
    }

    #[test]
    fn test_referral_commission_excludes_refunded_amount() {
        let mut u = ReferralCostUsage {
            amount: 10_000,
            refunded: 4_000,
            effective_rate: 10.0,
            ..Default::default()
        };
        assert_eq!(u.commission(), 600);
        u.refunded = 10_000;
        assert_eq!(u.commission(), 0);
        u.refunded = 20_000;
        assert_eq!(u.commission(), 0);
    }

    #[test]
    fn test_user_payment_method_is_expired() {
        let mut pm = UserPaymentMethod {
            exp_year: Some(2029),
            exp_month: Some(12),
            ..Default::default()
        };
        // Before expiry
        assert!(!pm.is_expired(2029, 11));
        // Same month is not yet expired
        assert!(!pm.is_expired(2029, 12));
        // After expiry month
        assert!(pm.is_expired(2030, 1));
        assert!(pm.is_expired(2029, 12) == false);
        // Earlier year
        assert!(!pm.is_expired(2028, 12));
        // Missing expiry data -> never expired
        pm.exp_year = None;
        assert!(!pm.is_expired(2030, 1));
        pm.exp_year = Some(2029);
        pm.exp_month = None;
        assert!(!pm.is_expired(2030, 1));
    }

    #[test]
    fn test_internet_registry_min_prefix_sizes() {
        // Test that all RIRs return correct minimum prefix sizes
        assert_eq!(InternetRegistry::ARIN.min_ipv4_prefix_size(), 24);
        assert_eq!(InternetRegistry::RIPE.min_ipv4_prefix_size(), 24);
        assert_eq!(InternetRegistry::APNIC.min_ipv4_prefix_size(), 24);
        assert_eq!(InternetRegistry::LACNIC.min_ipv4_prefix_size(), 24);
        assert_eq!(InternetRegistry::AFRINIC.min_ipv4_prefix_size(), 24);

        assert_eq!(InternetRegistry::ARIN.min_ipv6_prefix_size(), 48);
        assert_eq!(InternetRegistry::RIPE.min_ipv6_prefix_size(), 48);
        assert_eq!(InternetRegistry::APNIC.min_ipv6_prefix_size(), 48);
        assert_eq!(InternetRegistry::LACNIC.min_ipv6_prefix_size(), 48);
        assert_eq!(InternetRegistry::AFRINIC.min_ipv6_prefix_size(), 48);
    }

    #[test]
    fn test_admin_resource_dns_server_roundtrip() {
        assert_eq!(
            "dns_server".parse::<AdminResource>().unwrap(),
            AdminResource::DnsServer
        );
        assert_eq!(AdminResource::DnsServer.to_string(), "dns_server");
        assert_eq!(
            AdminResource::try_from(22u16).unwrap(),
            AdminResource::DnsServer
        );
        assert!(AdminResource::all().contains(&AdminResource::DnsServer));
    }

    #[test]
    fn test_admin_resource_user_payment_method_roundtrip() {
        assert_eq!(
            "user_payment_method".parse::<AdminResource>().unwrap(),
            AdminResource::UserPaymentMethod
        );
        assert_eq!(
            AdminResource::UserPaymentMethod.to_string(),
            "user_payment_method"
        );
        assert_eq!(
            AdminResource::try_from(23u16).unwrap(),
            AdminResource::UserPaymentMethod
        );
        assert!(AdminResource::all().contains(&AdminResource::UserPaymentMethod));
    }

    #[test]
    fn test_admin_resource_cost_roundtrip() {
        assert_eq!(
            "resource_cost".parse::<AdminResource>().unwrap(),
            AdminResource::ResourceCost
        );
        assert_eq!(AdminResource::ResourceCost.to_string(), "resource_cost");
        assert_eq!(
            AdminResource::try_from(24u16).unwrap(),
            AdminResource::ResourceCost
        );
        assert!(AdminResource::all().contains(&AdminResource::ResourceCost));
    }

    #[test]
    fn test_admin_resource_referral_roundtrip() {
        assert_eq!(
            "referral".parse::<AdminResource>().unwrap(),
            AdminResource::Referral
        );
        assert_eq!(AdminResource::Referral.to_string(), "referral");
        assert_eq!(
            AdminResource::try_from(25u16).unwrap(),
            AdminResource::Referral
        );
        assert!(AdminResource::all().contains(&AdminResource::Referral));
    }

    #[test]
    fn test_admin_resource_vm_addon_price_roundtrip() {
        assert_eq!(
            "vm_addon_price".parse::<AdminResource>().unwrap(),
            AdminResource::VmAddonPrice
        );
        assert_eq!(AdminResource::VmAddonPrice.to_string(), "vm_addon_price");
        assert_eq!(
            AdminResource::try_from(36u16).unwrap(),
            AdminResource::VmAddonPrice
        );
        assert!(AdminResource::all().contains(&AdminResource::VmAddonPrice));
    }

    #[test]
    fn test_admin_resource_ip_order_roundtrip() {
        assert_eq!(
            "ip_order".parse::<AdminResource>().unwrap(),
            AdminResource::IpOrder
        );
        assert_eq!(AdminResource::IpOrder.to_string(), "ip_order");
        assert_eq!(
            AdminResource::try_from(37u16).unwrap(),
            AdminResource::IpOrder
        );
        assert!(AdminResource::all().contains(&AdminResource::IpOrder));
    }

    #[test]
    fn test_ip_order_state_in_flight() {
        assert!(IpOrderState::AwaitingApproval.is_in_flight());
        assert!(IpOrderState::Approved.is_in_flight());
        assert!(IpOrderState::Ordering.is_in_flight());
        assert!(IpOrderState::Ordered.is_in_flight());
        assert!(!IpOrderState::Delivered.is_in_flight());
        assert!(!IpOrderState::Failed.is_in_flight());
        assert!(!IpOrderState::Rejected.is_in_flight());
    }

    #[test]
    fn test_vm_addon_kind_roundtrip() {
        assert_eq!(
            "snapshot".parse::<VmAddonKind>().unwrap(),
            VmAddonKind::Snapshot
        );
        assert_eq!(VmAddonKind::Snapshot.to_string(), "snapshot");
        assert!("disk".parse::<VmAddonKind>().is_err());
        assert_eq!(
            serde_json::to_string(&VmAddonKind::Snapshot).unwrap(),
            "\"snapshot\""
        );
        assert_eq!(LineItemType::VmAddon.to_string(), "VM Add-on");
        assert_eq!(
            SubscriptionPaymentType::AddonChange.to_string(),
            "AddonChange"
        );
    }

    #[test]
    fn test_cost_type_and_resource_type_roundtrip() {
        assert_eq!(
            "vm_host".parse::<CostResourceType>().unwrap(),
            CostResourceType::VmHost
        );
        assert_eq!(
            "ip_range".parse::<CostResourceType>().unwrap(),
            CostResourceType::IpRange
        );
        assert_eq!(CostResourceType::IpRange.to_string(), "ip_range");
        assert_eq!(
            "generic".parse::<CostResourceType>().unwrap(),
            CostResourceType::Generic
        );
        assert_eq!(CostResourceType::Generic.to_string(), "generic");
        assert_eq!(
            "recurring".parse::<CostType>().unwrap(),
            CostType::Recurring
        );
        assert_eq!("one_time".parse::<CostType>().unwrap(), CostType::OneTime);
        assert_eq!(CostType::OneTime.to_string(), "one_time");
    }

    #[test]
    fn test_cpu_mfg_from_str() {
        assert_eq!("intel".parse::<CpuMfg>().unwrap(), CpuMfg::Intel);
        assert_eq!("Intel".parse::<CpuMfg>().unwrap(), CpuMfg::Intel);
        assert_eq!("INTEL".parse::<CpuMfg>().unwrap(), CpuMfg::Intel);
        assert_eq!("amd".parse::<CpuMfg>().unwrap(), CpuMfg::Amd);
        assert_eq!("AMD".parse::<CpuMfg>().unwrap(), CpuMfg::Amd);
        assert_eq!("apple".parse::<CpuMfg>().unwrap(), CpuMfg::Apple);
        assert_eq!("nvidia".parse::<CpuMfg>().unwrap(), CpuMfg::Nvidia);
        assert_eq!("unknown".parse::<CpuMfg>().unwrap(), CpuMfg::Unknown);
        assert!("invalid".parse::<CpuMfg>().is_err());
        assert!("".parse::<CpuMfg>().is_err());
    }

    #[test]
    fn test_admin_action_bulk_update_roundtrip() {
        // Display / FromStr / TryFrom round-trip for the new bulk_update action
        assert_eq!(AdminAction::BulkUpdate.to_string(), "bulk_update");
        assert_eq!(
            "bulk_update".parse::<AdminAction>().unwrap(),
            AdminAction::BulkUpdate
        );
        assert_eq!(
            "bulk".parse::<AdminAction>().unwrap(),
            AdminAction::BulkUpdate
        );
        assert_eq!(
            AdminAction::try_from(4u16).unwrap(),
            AdminAction::BulkUpdate
        );
        assert_eq!(AdminAction::BulkUpdate as u16, 4);
        assert!(AdminAction::all().contains(&AdminAction::BulkUpdate));
    }

    #[test]
    fn test_cpu_arch_from_str() {
        assert_eq!("x86_64".parse::<CpuArch>().unwrap(), CpuArch::X86_64);
        assert_eq!("X86_64".parse::<CpuArch>().unwrap(), CpuArch::X86_64);
        assert_eq!("x86-64".parse::<CpuArch>().unwrap(), CpuArch::X86_64);
        assert_eq!("amd64".parse::<CpuArch>().unwrap(), CpuArch::X86_64);
        assert_eq!("arm64".parse::<CpuArch>().unwrap(), CpuArch::ARM64);
        assert_eq!("ARM64".parse::<CpuArch>().unwrap(), CpuArch::ARM64);
        assert_eq!("aarch64".parse::<CpuArch>().unwrap(), CpuArch::ARM64);
        assert_eq!("unknown".parse::<CpuArch>().unwrap(), CpuArch::Unknown);
        assert!("invalid".parse::<CpuArch>().is_err());
        assert!("".parse::<CpuArch>().is_err());
    }

    #[test]
    fn test_cpu_mfg_display_roundtrip() {
        for mfg in [
            CpuMfg::Unknown,
            CpuMfg::Intel,
            CpuMfg::Amd,
            CpuMfg::Apple,
            CpuMfg::Nvidia,
        ] {
            let s = mfg.to_string();
            let parsed: CpuMfg = s.parse().unwrap();
            assert_eq!(parsed, mfg);
        }
    }

    #[test]
    fn test_cpu_arch_display_roundtrip() {
        for arch in [CpuArch::Unknown, CpuArch::X86_64, CpuArch::ARM64] {
            let s = arch.to_string();
            let parsed: CpuArch = s.parse().unwrap();
            assert_eq!(parsed, arch);
        }
    }

    #[test]
    fn test_payment_method_roundtrip() {
        for (s, m) in [
            ("lightning", PaymentMethod::Lightning),
            ("revolut", PaymentMethod::Revolut),
            ("paypal", PaymentMethod::Paypal),
            ("stripe", PaymentMethod::Stripe),
            ("onchain", PaymentMethod::OnChain),
            ("fixedfloat", PaymentMethod::FixedFloat),
            ("gateway", PaymentMethod::Gateway),
        ] {
            assert_eq!(PaymentMethod::from_str(s).unwrap(), m);
        }
        assert_eq!(PaymentMethod::OnChain.to_string(), "OnChain");
        assert!(PaymentMethod::from_str("bogus").is_err());
    }

    #[test]
    fn test_payment_method_all_lists_every_variant_with_a_parsable_name() {
        fn slot(m: PaymentMethod) -> usize {
            match m {
                PaymentMethod::Lightning => 0,
                PaymentMethod::Revolut => 1,
                PaymentMethod::Paypal => 2,
                PaymentMethod::Stripe => 3,
                PaymentMethod::OnChain => 4,
                PaymentMethod::FixedFloat => 5,
                PaymentMethod::Gateway => 6,
                PaymentMethod::Scruple => 7,
            }
        }
        for (i, m) in PaymentMethod::ALL.iter().enumerate() {
            assert_eq!(slot(*m), i);
            assert_eq!(PaymentMethod::from_str(&m.api_name()).unwrap(), *m);
        }
    }

    #[test]
    fn gateway_provider_config_round_trips_with_defaults() {
        let json = serde_json::json!({
            "type": "gateway",
            "url": "https://pay.example",
            "api_key": "k",
            "webhook_secret": "s",
            "handles": ["lightning", "OnChain"]
        });
        let cfg: ProviderConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.provider_type(), "gateway");
        assert_eq!(cfg.payment_method(), PaymentMethod::Gateway);
        let gw = cfg.as_gateway().unwrap();
        assert_eq!(gw.tolerance_seconds, 300);
        assert_eq!(gw.off_session_renewals, GatewayOffSession::Off);
        assert!(gw.handles_method(PaymentMethod::OnChain));
        assert!(!gw.handles_method(PaymentMethod::Stripe));
        let back = serde_json::to_value(&cfg).unwrap();
        assert_eq!(back["handles"], serde_json::json!(["lightning", "onchain"]));
        let bad = serde_json::json!({
            "type": "gateway", "url": "u", "api_key": "k",
            "webhook_secret": "s", "handles": ["bogus"]
        });
        assert!(serde_json::from_value::<ProviderConfig>(bad).is_err());
    }

    #[test]
    fn test_provider_config_onchain() {
        let config = ProviderConfig::OnChain(OnChainProviderConfig {
            url: "https://localhost:10009".to_string(),
            cert_path: "/tls.cert".into(),
            macaroon_path: "/admin.macaroon".into(),
            address_type: OnChainAddressType::TaprootPubkey,
            account: Some("deposits".to_string()),
            min_confirmations: 3,
            unpaid_purge_grace_hours: 24,
        });
        assert_eq!(config.provider_type(), "onchain");
        assert_eq!(config.payment_method(), PaymentMethod::OnChain);
        assert!(config.as_onchain().is_some());
        assert!(config.as_lnd().is_none());
        assert!(
            ProviderConfig::Lnd(LndConfig {
                url: "".to_string(),
                cert_path: "".into(),
                macaroon_path: "".into(),
            })
            .as_onchain()
            .is_none()
        );

        // serde round-trip via PaymentMethodConfig helpers
        let mut pmc = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::OnChain,
            "onchain".to_string(),
            true,
            config,
        );
        assert_eq!(pmc.provider_type, "onchain");
        let parsed = pmc.get_provider_config().expect("config round-trips");
        let oc = parsed.as_onchain().unwrap();
        assert_eq!(oc.url, "https://localhost:10009");
        assert_eq!(oc.address_type, OnChainAddressType::TaprootPubkey);
        assert_eq!(oc.account.as_deref(), Some("deposits"));
        assert_eq!(oc.min_confirmations, 3);
        pmc.set_provider_config(parsed);
        assert_eq!(pmc.provider_type, "onchain");
    }

    #[test]
    fn test_provider_config_fixedfloat() {
        let json = serde_json::json!({
            "type": "fixedfloat",
            "api_key": "k",
            "api_secret": "s"
        });
        let cfg: ProviderConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.provider_type(), "fixedfloat");
        assert_eq!(cfg.payment_method(), PaymentMethod::FixedFloat);
        let ff = cfg.as_fixedfloat().unwrap();
        assert_eq!((ff.api_key.as_str(), ff.api_secret.as_str()), ("k", "s"));
        assert!(ff.url.is_none() && ff.refcode.is_none() && ff.afftax.is_none());
        assert!(cfg.as_onchain().is_none());
        assert!(
            ProviderConfig::OnChain(OnChainProviderConfig {
                url: String::new(),
                cert_path: "".into(),
                macaroon_path: "".into(),
                address_type: OnChainAddressType::default(),
                account: None,
                min_confirmations: 1,
                unpaid_purge_grace_hours: 24,
            })
            .as_fixedfloat()
            .is_none()
        );
        let mut pmc = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::FixedFloat,
            "xmr".to_string(),
            true,
            cfg,
        );
        assert_eq!(pmc.provider_type, "fixedfloat");
        let parsed = pmc.get_provider_config().unwrap();
        pmc.set_provider_config(parsed);
        assert_eq!(pmc.provider_type, "fixedfloat");
    }

    #[test]
    fn test_onchain_provider_config_defaults() {
        // Old configs without the new fields deserialize with defaults
        let json = serde_json::json!({
            "type": "onchain",
            "url": "https://localhost:10009",
            "cert_path": "/tls.cert",
            "macaroon_path": "/admin.macaroon"
        });
        let cfg: ProviderConfig = serde_json::from_value(json).unwrap();
        let oc = cfg.as_onchain().unwrap();
        assert_eq!(oc.address_type, OnChainAddressType::WitnessPubkeyHash);
        assert_eq!(oc.account, None);
        assert_eq!(oc.min_confirmations, 1);
    }
}

/// Available IP Space - Inventory of IP ranges available for sale
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct AvailableIpSpace {
    pub id: u64,
    /// Company that owns this IP space inventory
    pub company_id: u64,
    pub cidr: String,
    pub min_prefix_size: u16,
    pub max_prefix_size: u16,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    pub registry: InternetRegistry,
    pub external_id: Option<String>,
    pub is_available: bool,
    pub is_reserved: bool,
    pub metadata: Option<serde_json::Value>,
}

/// IP Space Pricing - Pricing for different prefix sizes from an IP block
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct IpSpacePricing {
    pub id: u64,
    pub available_ip_space_id: u64,
    pub prefix_size: u16,
    pub price_per_month: u64,
    pub currency: String,
    pub setup_fee: u64,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

/// IP Range Subscription - Stores IP ranges sold to users via subscriptions
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct IpRangeSubscription {
    pub id: u64,
    pub subscription_line_item_id: u64,
    pub available_ip_space_id: u64,
    pub created: DateTime<Utc>,
    pub cidr: String,
    /// The origin AS number the customer announces this prefix from. Mutable
    /// operational state (a re-home re-issues the route object + ROA); `None`
    /// until the customer configures it, in which case no registry objects
    /// exist yet.
    pub origin_asn: Option<u32>,
    pub is_active: bool,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub metadata: Option<serde_json::Value>,
}

/// Lifecycle status of a sponsored ASN request.
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum AsnSubscriptionStatus {
    /// Sponsorship request filed with the RIR, awaiting assignment.
    #[default]
    Requested = 0,
    /// The RIR assigned the AS number.
    Assigned = 1,
    /// The request failed or was withdrawn.
    Failed = 2,
}

impl Display for AsnSubscriptionStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AsnSubscriptionStatus::Requested => write!(f, "requested"),
            AsnSubscriptionStatus::Assigned => write!(f, "assigned"),
            AsnSubscriptionStatus::Failed => write!(f, "failed"),
        }
    }
}

impl FromStr for AsnSubscriptionStatus {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "requested" | "pending" => Ok(AsnSubscriptionStatus::Requested),
            "assigned" | "active" => Ok(AsnSubscriptionStatus::Assigned),
            "failed" | "withdrawn" => Ok(AsnSubscriptionStatus::Failed),
            _ => Err(anyhow!("unknown ASN subscription status: {}", s)),
        }
    }
}

/// ASN Subscription - a sponsored AS number sold to a user via a subscription.
///
/// Unlike an IP range, the AS number is a unique registry resource assigned by
/// the RIR (an async, admin-in-the-loop process), so `asn` is `None` until
/// assigned and `status` tracks the request lifecycle.
#[derive(FromRow, Clone, Debug, Serialize, Deserialize)]
pub struct AsnSubscription {
    pub id: u64,
    pub subscription_line_item_id: u64,
    /// Registry the ASN is (to be) sponsored under.
    pub registry: InternetRegistry,
    /// The assigned AS number; `None` until the RIR assigns it.
    pub asn: Option<u32>,
    pub status: AsnSubscriptionStatus,
    pub created: DateTime<Utc>,
    /// When the RIR assigned the number (`None` while pending).
    pub assigned_at: Option<DateTime<Utc>>,
    pub is_active: bool,
    pub ended_at: Option<DateTime<Utc>>,
    /// Primary key of the created `aut-num` whois object, once created.
    pub aut_num_ref: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

/// Lightning provider configuration - LND
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LndConfig {
    /// LND REST API URL
    pub url: String,
    /// Path to TLS certificate
    pub cert_path: PathBuf,
    /// Path to macaroon file
    pub macaroon_path: PathBuf,
}

/// Revolut provider configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevolutProviderConfig {
    /// Revolut API URL
    pub url: String,
    /// API token
    pub token: String,
    /// API version string
    pub api_version: String,
    /// Public key for client-side integration
    pub public_key: String,
    /// Webhook signing secret (populated after webhook registration)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

/// Stripe provider configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StripeProviderConfig {
    /// Secret API key
    pub secret_key: String,
    /// Publishable key for client-side
    pub publishable_key: String,
    /// Webhook secret for verifying callbacks
    pub webhook_secret: String,
}

/// On-chain receive-address type (mirrors LND's supported families)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnChainAddressType {
    /// Pay-to-witness-public-key-hash (`p2wkh`, bech32)
    #[default]
    WitnessPubkeyHash,
    /// Nested pay-to-witness-public-key-hash (`np2wkh`, base58)
    NestedPubkeyHash,
    /// Pay-to-taproot (`p2tr`, bech32m)
    TaprootPubkey,
}

/// On-chain Bitcoin provider configuration (LND wallet backend)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnChainProviderConfig {
    /// LND gRPC API URL
    pub url: String,
    /// Path to TLS certificate
    pub cert_path: PathBuf,
    /// Path to macaroon file
    pub macaroon_path: PathBuf,
    /// Type of receive address to derive
    #[serde(default)]
    pub address_type: OnChainAddressType,
    /// Optional wallet account name (`None` uses the default account)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Confirmations required before a deposit is settled
    #[serde(default = "default_min_confirmations")]
    pub min_confirmations: u32,
    #[serde(default = "default_unpaid_purge_grace_hours")]
    pub unpaid_purge_grace_hours: u32,
}

fn default_unpaid_purge_grace_hours() -> u32 {
    24
}

fn default_min_confirmations() -> u32 {
    1
}

/// PayPal provider configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaypalProviderConfig {
    /// Client ID
    pub client_id: String,
    /// Client secret
    pub client_secret: String,
    /// Mode: "sandbox" or "live"
    pub mode: String,
}

/// FixedFloat swap provider configuration (any supported coin to BTC, settling to the on-chain wallet)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixedFloatProviderConfig {
    /// API key
    pub api_key: String,
    /// API secret used to sign requests
    pub api_secret: String,
    /// Base URL override, defaults to the public FixedFloat API
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Affiliate code credited for orders
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refcode: Option<String>,
    /// Affiliate commission as a percentage of the swap, added to the customer's rate
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub afftax: Option<f32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScrupleProviderConfig {
    pub url: String,
    pub network: String,
    pub min_confirmations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_msat: Option<u64>,
    #[serde(default = "default_scruple_quote_secs")]
    pub quote_secs: u32,
    #[serde(default = "default_scruple_poll_secs")]
    pub poll_secs: u32,
    #[serde(default = "default_scruple_timeout_secs")]
    pub timeout_secs: u32,
    #[serde(default = "default_scruple_low_addresses")]
    pub low_addresses: u32,
}

fn default_scruple_quote_secs() -> u32 {
    3600
}

fn default_scruple_poll_secs() -> u32 {
    60
}

fn default_scruple_timeout_secs() -> u32 {
    15
}

fn default_scruple_low_addresses() -> u32 {
    5
}

/// Typed provider configuration enum
/// Wraps all supported payment provider configurations
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProviderConfig {
    /// LND Lightning Network Daemon configuration
    Lnd(LndConfig),
    /// Revolut fiat payment configuration
    Revolut(RevolutProviderConfig),
    /// Stripe fiat payment configuration
    Stripe(StripeProviderConfig),
    /// PayPal fiat payment configuration
    Paypal(PaypalProviderConfig),
    /// On-chain Bitcoin payment configuration (LND wallet backend)
    #[serde(rename = "onchain")]
    OnChain(OnChainProviderConfig),
    /// Cryptocurrency payments swapped to Bitcoin through FixedFloat
    #[serde(rename = "fixedfloat")]
    FixedFloat(FixedFloatProviderConfig),
    Gateway(GatewayProviderConfig),
    Scruple(ScrupleProviderConfig),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayOffSession {
    #[default]
    Off,
    DryRun,
    Live,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayProviderConfig {
    pub url: String,
    pub api_key: String,
    pub webhook_secret: String,
    #[serde(default = "default_gateway_tolerance")]
    pub tolerance_seconds: i64,
    #[serde(default)]
    pub off_session_renewals: GatewayOffSession,
    #[serde(default, with = "handles_serde")]
    pub handles: Vec<PaymentMethod>,
}

mod handles_serde {
    use super::PaymentMethod;
    use serde::{Deserialize, Deserializer, Serializer, de::Error, ser::SerializeSeq};
    use std::str::FromStr;

    pub fn serialize<S: Serializer>(v: &[PaymentMethod], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for m in v {
            seq.serialize_element(&m.to_string().to_lowercase())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PaymentMethod>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| PaymentMethod::from_str(&s.to_lowercase()).map_err(D::Error::custom))
            .collect()
    }
}

fn default_gateway_tolerance() -> i64 {
    300
}

impl GatewayProviderConfig {
    pub fn handles_method(&self, method: PaymentMethod) -> bool {
        self.handles.contains(&method)
    }
}

pub const GATEWAY_HANDLEABLE: [PaymentMethod; 5] = [
    PaymentMethod::Lightning,
    PaymentMethod::OnChain,
    PaymentMethod::FixedFloat,
    PaymentMethod::Revolut,
    PaymentMethod::Stripe,
];

impl ProviderConfig {
    /// Get the provider type string for this config
    pub fn provider_type(&self) -> &'static str {
        match self {
            ProviderConfig::Lnd(_) => "lnd",
            ProviderConfig::Revolut(_) => "revolut",
            ProviderConfig::Stripe(_) => "stripe",
            ProviderConfig::Paypal(_) => "paypal",
            ProviderConfig::OnChain(_) => "onchain",
            ProviderConfig::FixedFloat(_) => "fixedfloat",
            ProviderConfig::Gateway(_) => "gateway",
            ProviderConfig::Scruple(_) => "scruple",
        }
    }

    /// Get the payment method for this provider config
    pub fn payment_method(&self) -> PaymentMethod {
        match self {
            ProviderConfig::Lnd(_) => PaymentMethod::Lightning,
            ProviderConfig::Revolut(_) => PaymentMethod::Revolut,
            ProviderConfig::Stripe(_) => PaymentMethod::Stripe,
            ProviderConfig::Paypal(_) => PaymentMethod::Paypal,
            ProviderConfig::OnChain(_) => PaymentMethod::OnChain,
            ProviderConfig::FixedFloat(_) => PaymentMethod::FixedFloat,
            ProviderConfig::Gateway(_) => PaymentMethod::Gateway,
            ProviderConfig::Scruple(_) => PaymentMethod::Scruple,
        }
    }

    /// Get LND config if this is an LND provider
    pub fn as_lnd(&self) -> Option<&LndConfig> {
        match self {
            ProviderConfig::Lnd(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Get Revolut config if this is a Revolut provider
    pub fn as_revolut(&self) -> Option<&RevolutProviderConfig> {
        match self {
            ProviderConfig::Revolut(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Get Stripe config if this is a Stripe provider
    pub fn as_stripe(&self) -> Option<&StripeProviderConfig> {
        match self {
            ProviderConfig::Stripe(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Get PayPal config if this is a PayPal provider
    pub fn as_paypal(&self) -> Option<&PaypalProviderConfig> {
        match self {
            ProviderConfig::Paypal(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Get on-chain config if this is an on-chain provider
    pub fn as_onchain(&self) -> Option<&OnChainProviderConfig> {
        match self {
            ProviderConfig::OnChain(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn as_gateway(&self) -> Option<&GatewayProviderConfig> {
        match self {
            ProviderConfig::Gateway(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn as_scruple(&self) -> Option<&ScrupleProviderConfig> {
        match self {
            ProviderConfig::Scruple(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Get FixedFloat config if this is a FixedFloat provider
    pub fn as_fixedfloat(&self) -> Option<&FixedFloatProviderConfig> {
        match self {
            ProviderConfig::FixedFloat(cfg) => Some(cfg),
            _ => None,
        }
    }
}

/// Payment method configuration stored in database
/// Replaces YAML config for payment providers
#[derive(FromRow, Clone, Debug)]
pub struct PaymentMethodConfig {
    /// Unique id of this configuration
    pub id: u64,
    /// Company that owns this payment method configuration
    pub company_id: u64,
    /// Payment method type (Lightning, Revolut, etc.)
    pub payment_method: PaymentMethod,
    /// Display name for this configuration
    pub name: String,
    /// Whether this payment method is enabled
    pub enabled: bool,
    /// Provider type string (e.g., "lnd", "revolut")
    pub provider_type: String,
    /// JSON configuration for the provider
    pub config: Option<serde_json::Value>,
    /// Processing fee percentage rate (e.g., 1.0 for 1%)
    pub processing_fee_rate: Option<f32>,
    /// Processing fee base amount in smallest currency unit
    pub processing_fee_base: Option<u64>,
    /// Currency for the processing fee base
    pub processing_fee_currency: Option<String>,
    /// Minimum processable amount in the smallest unit of `min_amount_currency`
    /// (cents for fiat, millisats for BTC). `None` (or 0) means no minimum.
    /// Payments whose gross total is below this are rejected for this method.
    pub min_amount: Option<u64>,
    /// Currency for `min_amount`
    pub min_amount_currency: Option<String>,
    /// Supported currency codes (e.g., "EUR", "USD", "BTC")
    /// Empty means use default currencies based on payment method type
    pub supported_currencies: CommaSeparated<String>,
    /// Created timestamp
    pub created: DateTime<Utc>,
    /// Last modified timestamp
    pub modified: DateTime<Utc>,
}

impl PaymentMethodConfig {
    /// Get the typed provider configuration
    /// Returns None if config is None or deserialization fails
    pub fn get_provider_config(&self) -> Option<ProviderConfig> {
        self.config
            .as_ref()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Set the provider configuration from a typed config
    /// Updates both the config JSON and provider_type field
    pub fn set_provider_config(&mut self, provider_config: ProviderConfig) {
        self.provider_type = provider_config.provider_type().to_string();
        self.config = serde_json::to_value(&provider_config).ok();
    }

    /// Create a new PaymentMethodConfig with a typed provider configuration
    pub fn new_with_config(
        company_id: u64,
        payment_method: PaymentMethod,
        name: String,
        enabled: bool,
        provider_config: ProviderConfig,
    ) -> Self {
        let provider_type = provider_config.provider_type().to_string();
        let config = serde_json::to_value(&provider_config).ok();
        Self {
            id: 0,
            company_id,
            payment_method,
            name,
            enabled,
            provider_type,
            config,
            processing_fee_rate: None,
            processing_fee_base: None,
            processing_fee_currency: None,
            min_amount: None,
            min_amount_currency: None,
            supported_currencies: CommaSeparated::default(),
            created: Utc::now(),
            modified: Utc::now(),
        }
    }
}

/// A predefined managed application in the catalog.
///
/// Each app is defined by a **docker-compose-style YAML** blob (`compose`) that
/// describes the container image(s), ports, environment and volumes. The
/// customer UI renders forms from that spec, and `lnvps_operator` translates it
/// (merged with a deployment's chosen config) into Kubernetes objects. Apps are
/// billed through the subscription engine using the inline pricing fields
/// (`amount`/`currency`/`interval_*`, matching [`VmCostPlan`]).
#[derive(FromRow, Clone, Debug)]
pub struct App {
    pub id: u64,
    /// URL/DNS-safe slug (e.g. `nostr-relay`); unique.
    pub name: String,
    /// Human-friendly catalog name.
    pub display_name: String,
    pub description: Option<String>,
    /// Optional icon/logo URL for the catalog UI.
    pub icon: Option<String>,
    /// Optional canonical source repository URL (e.g. the project's GitHub),
    /// so the catalog UI can link to it / render its README.
    #[sqlx(default)]
    pub repo_url: Option<String>,
    /// Shortest phrase that is true of this app and not of its neighbour, used
    /// to build the public page's title from data instead of hardcoding one
    /// per slug: the catalog UI renders `{display_name} Hosting — Managed
    /// {category}`.
    ///
    /// Free text on purpose — an enum would need a migration per
    /// newly-onboarded class of app, which reproduces the hardcoding one layer
    /// down. Required, because a missing category renders a
    /// correct-but-generic title and errors nowhere.
    ///
    /// **Format contract — whatever is typed here is what search engines
    /// show, and nothing downstream can repair it:**
    /// - Sentence case, proper nouns capitalised: `Nostr relay`, not `nostr
    ///   relay` or `Nostr Relay`. `text-transform` does not apply to `<title>`
    ///   or `<meta>`, and title-casing free text in JS mangles `NIP-96`,
    ///   `HTTP`, `Git`.
    /// - No article, no "hosting", no "managed", no trailing punctuation — the
    ///   frontend template supplies all four.
    /// - More specific than a taxonomy bucket: `Community Nostr relay` for
    ///   Pyramid, `Personal Nostr relay` for HAVEN, plain `Nostr relay` for
    ///   strfry. Bucketing gives most of the catalog an identical title suffix.
    ///
    /// Known trade-off: values this specific do not group, so a future
    /// "show me all relays" catalog facet needs a second, coarser column. That
    /// is accepted — the title is what this field exists for.
    pub category: String,
    /// Optional per-app override for the public page `<title>`.
    ///
    /// Set only when the templated title is not good enough. Overrides arrive
    /// over the wire and so are never extracted for translation — they are an
    /// English-only escape hatch, and [`App::category`] is what carries the
    /// general, localisable case.
    #[sqlx(default)]
    pub seo_title: Option<String>,
    /// Optional per-app override for the public page meta description. Same
    /// English-only caveat as [`App::seo_title`].
    #[sqlx(default)]
    pub seo_description: Option<String>,
    /// JSON object of language code to translated [`App::category`], e.g.
    /// `{"de":"Nostr-Relay"}`. Null when the app has none, in which case the
    /// built-in table for seeded categories applies.
    #[sqlx(default)]
    pub category_translations: Option<String>,
    /// Docker-compose-style YAML defining the app (image, ports, env, volumes).
    pub compose: String,
    /// Recurring price in the smallest currency unit (cents / millisats).
    pub amount: u64,
    pub currency: String,
    /// Billing interval, e.g. `1` `Month`.
    pub interval_amount: u64,
    pub interval_type: IntervalType,
    /// One-off setup fee in the smallest currency unit (0 = none).
    pub setup_amount: u64,
    /// Whether the app is offered in the catalog.
    pub enabled: bool,
    /// Resource footprint computed from the compose (Σ service CPU requests, in
    /// millicores). Denormalized for cheap cluster-capacity accounting.
    #[sqlx(default)]
    pub cpu_milli: u64,
    /// Memory footprint in bytes.
    #[sqlx(default)]
    pub memory_bytes: u64,
    /// Persistent storage footprint in bytes.
    #[sqlx(default)]
    pub storage_bytes: u64,
    pub created: DateTime<Utc>,
}

/// A coarse grouping label for the app catalog, from a controlled vocabulary.
///
/// The second axis to [`App::category`], not a replacement for it. `category`
/// is exactly one specific human phrase used to build a page title;
/// a tag is zero-or-more coarse slugs used for filters, facets and
/// `/apps/tag/{slug}` landing pages. An app is legitimately several things at
/// once — route96 is both a media server and a Nostr thing — so the grouping
/// axis is many-to-many and a column would force a false choice.
///
/// The vocabulary is controlled: admins pick from existing slugs and unknown
/// ones are rejected rather than auto-created, because auto-creation is
/// exactly the drift (`Nostr relay` / `nostr-relay` / `nostr` as three tags)
/// that a real table exists to prevent.
#[derive(FromRow, Clone, Debug)]
pub struct AppTag {
    pub id: u64,
    /// URL-safe slug; the path segment in `/apps/tag/{slug}` and the value of
    /// the `?tag=` filter. Lowercase letters, digits and hyphens.
    pub slug: String,
    /// Label rendered on a chip or landing-page heading. Stored rather than
    /// derived from the slug because title-casing in JS mangles `NIP-96`,
    /// `HTTP` and `Git` — the same argument [`App::category`] makes for its
    /// own format contract.
    pub display_name: String,
    /// Optional lede for a tag landing page. A tag that only ever renders as
    /// a filter chip does not need one.
    pub description: Option<String>,
    pub created: DateTime<Utc>,
}

/// A Kubernetes cluster where apps can be deployed.
///
/// Linked to a [`Region`] so location, company, tax and currency resolve
/// exactly like VMs (`region.company_id`). The `lnvps_operator` instance that
/// runs inside a cluster is configured with its own cluster id and reconciles
/// only that cluster's deployments — no kube credentials are stored in the DB.
#[derive(FromRow, Clone, Debug)]
pub struct AppCluster {
    pub id: u64,
    pub name: String,
    /// Region this cluster belongs to (drives company / tax / currency).
    pub region_id: u64,
    /// Wildcard base domain for ingress hostnames on this cluster; a
    /// deployment's host is `"{deployment.name}.{ingress_domain}"`.
    pub ingress_domain: String,
    pub enabled: bool,
    /// Static total CPU capacity (millicores) available for app deployments.
    #[sqlx(default)]
    pub capacity_cpu_milli: u64,
    /// Static total memory capacity (bytes).
    #[sqlx(default)]
    pub capacity_memory_bytes: u64,
    /// Static total persistent-storage capacity (bytes).
    #[sqlx(default)]
    pub capacity_storage_bytes: u64,
    /// DNS server that publishes SRV records for this cluster's L4 deployments.
    /// `None` publishes nothing.
    #[sqlx(default)]
    pub dns_server_id: Option<u64>,
    /// Zone on `dns_server_id` that holds `ingress_domain`.
    #[sqlx(default)]
    pub dns_zone_id: Option<String>,
    pub created: DateTime<Utc>,
}

/// Desired run state of a deployment, set by the customer and honoured by the
/// operator (scale to 0 replicas when `Stopped`).
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum AppDeploymentDesiredState {
    #[default]
    Running = 0,
    Stopped = 1,
}

impl Display for AppDeploymentDesiredState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AppDeploymentDesiredState::Running => write!(f, "running"),
            AppDeploymentDesiredState::Stopped => write!(f, "stopped"),
        }
    }
}

/// Observed status of a deployment, written back by the operator as it
/// reconciles the Kubernetes resources.
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum AppDeploymentStatus {
    /// Created in the DB but not yet reconciled / not yet ready.
    #[default]
    Pending = 0,
    /// Reconciled and the workload is running.
    Running = 1,
    /// Scaled to zero at the customer's request.
    Stopped = 2,
    /// Reconciliation failed; see `status_message`.
    Error = 3,
    /// Being torn down.
    Deleting = 4,
}

impl Display for AppDeploymentStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AppDeploymentStatus::Pending => write!(f, "pending"),
            AppDeploymentStatus::Running => write!(f, "running"),
            AppDeploymentStatus::Stopped => write!(f, "stopped"),
            AppDeploymentStatus::Error => write!(f, "error"),
            AppDeploymentStatus::Deleting => write!(f, "deleting"),
        }
    }
}

/// How an artifact was captured, mirroring the compose `backup:` method.
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum AppBackupMethod {
    /// App-native logical dump, captured from the command's stdout.
    #[default]
    Command = 0,
    /// Raw tar of a persistent volume.
    Volume = 1,
    Exec = 2,
}

impl Display for AppBackupMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AppBackupMethod::Command => write!(f, "command"),
            AppBackupMethod::Volume => write!(f, "volume"),
            AppBackupMethod::Exec => write!(f, "exec"),
        }
    }
}

/// Lifecycle of one backup artifact.
///
/// `Completed` is the only state in which an object exists to download; a
/// `Failed` row is kept so the customer can see that a scheduled run did not
/// produce the backup they are counting on.
#[derive(Clone, Copy, Debug, sqlx::Type, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum AppBackupState {
    /// Recorded, waiting for the operator to create the Job.
    #[default]
    Pending = 0,
    /// The Job exists and is capturing or uploading.
    Running = 1,
    /// Uploaded; downloadable.
    Completed = 2,
    /// The capture or the upload failed; see `message`.
    Failed = 3,
}

impl Display for AppBackupState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AppBackupState::Pending => write!(f, "pending"),
            AppBackupState::Running => write!(f, "running"),
            AppBackupState::Completed => write!(f, "completed"),
            AppBackupState::Failed => write!(f, "failed"),
        }
    }
}

/// One captured artifact from one compose service.
///
/// A backup *run* covers the whole deployment, but each service that declares
/// a `backup:` method produces its own artifact from its own Job, so the run is
/// represented as the set of rows sharing a `run_id` rather than as a row of
/// its own.
#[derive(FromRow, Clone, Debug, PartialEq, Eq)]
pub struct AppDeploymentBackup {
    pub id: u64,
    pub deployment_id: u64,
    /// Groups the artifacts captured by the same run.
    pub run_id: String,
    /// Compose service the artifact came from.
    pub service: String,
    pub method: AppBackupMethod,
    /// Download filename.
    pub artifact: String,
    /// Object storage key. Server-derived: the customer addresses a backup by
    /// `id` and never supplies any part of a path.
    pub object_key: Option<String>,
    /// Uploaded size, once the object has been observed.
    pub size_bytes: Option<u64>,
    pub state: AppBackupState,
    /// Failure detail, when there is one.
    pub message: Option<String>,
    /// Started by the app's schedule rather than by the customer.
    pub scheduled: bool,
    pub created: DateTime<Utc>,
    pub started: Option<DateTime<Utc>>,
    pub completed: Option<DateTime<Utc>>,
    pub deleted: bool,
}

/// One compose service's last observed CPU and memory use.
///
/// Keyed by service rather than by pod: pods are replaced on every rollout, and
/// the limit the customer is measured against is the container's.
#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct AppDeploymentServiceUsage {
    pub deployment_id: u64,
    pub service: String,
    pub cpu_milli: u32,
    pub memory_bytes: u64,
    pub collected: DateTime<Utc>,
}

/// One VM's traffic for one UTC day, in bytes.
///
/// Accumulated by the worker from deltas between hypervisor counter readings,
/// so it is only as granular as the VM sweep interval: traffic on either side
/// of UTC midnight is attributed to the day the sample that observed it was
/// taken, which can misplace up to one poll interval's worth.
#[derive(FromRow, Clone, Debug, PartialEq, Eq)]
pub struct VmTrafficDaily {
    pub vm_id: u64,
    pub day: NaiveDate,
    /// Bytes received by the VM
    pub bytes_in: u64,
    /// Bytes sent by the VM; this is what a transfer quota counts
    pub bytes_out: u64,
}

/// One VM's traffic totalled over a date range, for fleet-wide reporting.
#[derive(FromRow, Clone, Debug, PartialEq, Eq)]
pub struct VmTrafficTotal {
    pub vm_id: u64,
    /// Owner, carried through from the VM so a report does not need a lookup
    /// per row to say whose traffic this is.
    pub user_id: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// The last raw counter reading taken for a VM, used as the delta baseline.
#[derive(FromRow, Clone, Debug, PartialEq, Eq)]
pub struct VmTrafficSample {
    pub vm_id: u64,
    pub last_bytes_in: u64,
    pub last_bytes_out: u64,
    pub sampled: DateTime<Utc>,
}

/// One persistent volume's last observed use.
///
/// `(service, name)` is the pair the operator turns into a PVC, and the size
/// limit is on that PVC, so a namespace total cannot say which volume is full.
#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct AppDeploymentVolumeUsage {
    pub deployment_id: u64,
    pub service: String,
    pub name: String,
    pub storage_bytes: u64,
    pub collected: DateTime<Utc>,
}

/// A customer's running instance of an [`App`].
///
/// Billed via the subscription engine: `subscription_line_item_id` links to a
/// [`SubscriptionLineItem`] of type [`LineItemType::App`], mirroring how
/// `vm.subscription_line_item_id` works. Reconciled into its own Kubernetes
/// namespace (`namespace`) by `lnvps_operator`.
#[derive(FromRow, Clone, Debug)]
pub struct AppDeployment {
    pub id: u64,
    pub user_id: u64,
    /// Catalog app being deployed.
    pub app_id: u64,
    /// Cluster this deployment runs on (drives placement + billing region).
    pub cluster_id: u64,
    /// Size of this deployment as a multiple of the catalog app's base
    /// footprint and price. `1` = the base app.
    ///
    /// The operator multiplies every container's CPU/memory limits and every
    /// PVC's size by this value, capacity accounting counts the multiplied
    /// footprint, and the subscription line item is priced at
    /// `app.amount * resource_multiplier`.
    ///
    /// Increase-only: PVCs cannot shrink, so a downgrade would strand storage.
    #[sqlx(default)]
    pub resource_multiplier: u32,
    /// Billing back-reference (subscription line item of type `App`).
    pub subscription_line_item_id: u64,
    /// User-chosen, DNS-safe instance name (used for the subdomain/host).
    pub name: String,
    /// Dedicated Kubernetes namespace for this deployment (isolation boundary).
    pub namespace: String,
    /// Public ingress hostname once assigned (e.g. `name.apps.lnvps.tld`).
    pub hostname: Option<String>,
    /// Public L4 port the operator allocated for an app that declares
    /// `expose: tcp|udp`. Players connect to `hostname:public_port`. Unique per
    /// cluster, and cleared when the deployment is deleted so the port is free
    /// to reuse.
    #[sqlx(default)]
    pub public_port: Option<u16>,
    /// Optional customer-owned domain (CNAME'd to `hostname` by the customer).
    /// When set, the operator adds it to the Ingress and cert-manager issues a
    /// TLS cert for it; the default `hostname` keeps working alongside it.
    pub custom_domain: Option<String>,
    /// Whether `custom_domain` has been observed resolving to the same address
    /// as `hostname`. Until it has, the domain is held: no ingress rule and no
    /// certificate request, so a domain entered before its CNAME exists cannot
    /// spend failed ACME validations on every reconcile.
    ///
    /// Cleared whenever the domain changes, set by the operator once the probe
    /// passes, and never cleared by a later failure — a transient resolver
    /// error must not take a live customer domain offline.
    #[sqlx(default)]
    pub custom_domain_verified: bool,
    /// Resolved per-deployment configuration (env values etc.), stored as an
    /// encrypted JSON blob so secret values are protected at rest. `None` until
    /// the customer supplies configuration.
    pub config: Option<EncryptedString>,
    /// Desired run state (customer-controlled).
    pub desired_state: AppDeploymentDesiredState,
    /// Observed status (operator-controlled).
    pub status: AppDeploymentStatus,
    /// Optional human-readable status/error detail from the operator.
    pub status_message: Option<String>,
    /// Last CPU usage observed in the cluster, summed across the deployment's
    /// containers. `None` until something has been observed — a deployment that
    /// has never run, or a cluster with no metrics source.
    #[sqlx(default)]
    pub usage_cpu_milli: Option<u32>,
    /// Last memory usage observed in the cluster, summed across the
    /// deployment's containers. `None` on the same terms as `usage_cpu_milli`.
    #[sqlx(default)]
    pub usage_memory_bytes: Option<u64>,
    /// Last volume usage observed, summed across the deployment's PVCs. Also
    /// `None` for a deployment that has no volumes, or when the metrics source
    /// does not carry kubelet volume statistics.
    #[sqlx(default)]
    pub usage_storage_bytes: Option<u64>,
    /// When the usage figures above were read. `None` while they are.
    #[sqlx(default)]
    pub usage_collected: Option<DateTime<Utc>>,
    pub created: DateTime<Utc>,
    /// Soft-delete flag; a deleted deployment is torn down by the operator and
    /// retained only for accounting.
    pub deleted: bool,
}

/// Optional filters for the admin app-deployment listing. Every field is
/// combined with `AND`; `None` means "don't filter on this". Passed as a struct
/// rather than positional arguments because the set is open-ended.
#[derive(Clone, Debug, Default)]
pub struct AppDeploymentFilter {
    pub user_id: Option<u64>,
    pub app_id: Option<u64>,
    pub cluster_id: Option<u64>,
    /// Matches deployments on any cluster in this region.
    pub region_id: Option<u64>,
    pub status: Option<AppDeploymentStatus>,
    pub desired_state: Option<AppDeploymentDesiredState>,
    /// Case-insensitive substring match against `name`, `hostname` and
    /// `custom_domain`.
    pub search: Option<String>,
    /// Include soft-deleted deployments. Deletion is a soft delete, so an
    /// admin needs this to inspect or confirm a teardown.
    pub include_deleted: bool,
}

// ── Support agent conversation history ──────────────────────────────

/// Who produced a message in a support-agent conversation.
///
/// Mirrors the OpenAI chat roles the agent replays, so a stored transcript can
/// be turned back into a request message list without further interpretation.
#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum AgentMessageRole {
    /// A message from the customer.
    #[default]
    User = 0,
    /// A message from the agent. May carry tool calls instead of prose.
    Assistant = 1,
    /// The result of executing a tool call.
    Tool = 2,
}

impl Display for AgentMessageRole {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentMessageRole::User => write!(f, "user"),
            AgentMessageRole::Assistant => write!(f, "assistant"),
            AgentMessageRole::Tool => write!(f, "tool"),
        }
    }
}

/// The channel a support message travelled over.
///
/// Recorded per message rather than per conversation because a single private
/// thread legitimately mixes email and live chat for the same customer.
#[derive(Clone, Copy, Debug, sqlx::Type, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum AgentChannel {
    /// IMAP/SMTP support mailbox.
    #[default]
    Email = 0,
    /// Public Nostr kind-1 mention.
    Nostr = 1,
    /// Live-chat WebSocket served by the API.
    WebChat = 2,
}

impl Display for AgentChannel {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentChannel::Email => write!(f, "email"),
            AgentChannel::Nostr => write!(f, "nostr"),
            AgentChannel::WebChat => write!(f, "webchat"),
        }
    }
}

/// A support-agent conversation thread.
///
/// See the `agent_conversation` migration for the `conversation_key`
/// namespacing rules — in particular, public Nostr threads are deliberately
/// kept separate from the shared private thread.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AgentConversation {
    pub id: u64,
    /// Namespaced sender identity (`user:<id>`, `email:<addr>`, `pubkey:<hex>`,
    /// `nostr:<hex>`).
    pub conversation_key: String,
    /// Resolved LNVPS user, when the sender matched an account.
    pub user_id: Option<u64>,
    /// Running LLM summary of everything at or below `compacted_upto`.
    pub summary: Option<String>,
    /// Highest [`AgentMessage::id`] folded into `summary`; `0` when nothing has
    /// been compacted. Only messages above this are replayed as LLM context.
    pub compacted_upto: u64,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    /// When the agent last emailed this thread to support.
    pub escalated_at: Option<DateTime<Utc>>,
    /// How many times the thread has been escalated.
    pub escalation_count: u64,
    /// The reason given in the latest escalation.
    pub escalation_reason: Option<String>,
    /// Comma separated VM ids named in the latest escalation.
    pub escalation_vm_ids: Option<String>,
}

/// A single message in a support-agent conversation.
///
/// Append-only: rows are never updated or deleted in normal operation, so the
/// table doubles as the training corpus.
#[derive(FromRow, Clone, Debug)]
pub struct AgentMessage {
    pub id: u64,
    pub conversation_id: u64,
    pub role: AgentMessageRole,
    pub channel: AgentChannel,
    /// Message text, encrypted at rest — transcripts contain customer PII.
    /// `None` for an assistant turn that only requested tool calls.
    pub content: Option<EncryptedString>,
    /// JSON array of `{id, name, arguments}` when the assistant requested tools.
    ///
    /// Bytes rather than `String` because MariaDB implements `JSON` as
    /// `LONGTEXT` with the binary `utf8mb4_bin` collation, which sqlx surfaces
    /// as a BLOB — decoding it straight into `String` fails at runtime. Same
    /// treatment as [`VmHistory::metadata`].
    pub tool_calls: Option<Vec<u8>>,
    /// For [`AgentMessageRole::Tool`], the tool call this row answers.
    pub tool_call_id: Option<String>,
    pub created: DateTime<Utc>,
}

/// A conversation plus the counters a list view needs.
///
/// Carries the aggregates rather than making the caller count per row: a list
/// of threads is useless without "how many messages" and "when last active",
/// and fetching those separately is a query per row.
#[derive(FromRow, Clone, Debug, Default)]
pub struct AgentConversationOverview {
    pub id: u64,
    pub conversation_key: String,
    pub user_id: Option<u64>,
    pub summary: Option<String>,
    pub compacted_upto: u64,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    /// Total messages in the thread, ignoring the compaction watermark.
    pub message_count: u64,
    /// When the newest message landed. `None` for a thread whose row exists but
    /// which has never carried a message.
    pub last_message_at: Option<DateTime<Utc>>,
    pub escalated_at: Option<DateTime<Utc>>,
    pub escalation_count: u64,
    pub escalation_reason: Option<String>,
    pub escalation_vm_ids: Option<String>,
}

/// Which conversations to return from [`crate::LNVpsDb::list_agent_conversations`].
///
/// Deliberately has no message-content search: `agent_message.content` is
/// encrypted at rest, so the database cannot match against it. Filtering is on
/// the thread identity only.
#[derive(Clone, Debug, Default)]
pub struct AgentConversationFilter {
    /// Only threads belonging to this resolved account.
    pub user_id: Option<u64>,
    /// Substring match against `conversation_key`. Matches the namespace prefix
    /// too, so `nostr:` selects every public thread.
    pub key_search: Option<String>,
}

/// A message queued for insertion into a conversation.
///
/// Separate from [`AgentMessage`] because the id, conversation and timestamp are
/// assigned by the database on append.
#[derive(Clone, Debug)]
pub struct NewAgentMessage {
    pub role: AgentMessageRole,
    pub channel: AgentChannel,
    pub content: Option<String>,
    pub tool_calls: Option<String>,
    pub tool_call_id: Option<String>,
}

#[cfg(test)]
mod rbac_grant_tests {
    use super::*;

    /// Every admin resource must be granted to `super_admin` by a migration.
    ///
    /// This exists because the marketplace resources were not. There is no
    /// super-admin bypass — the check is a set lookup against granted tuples —
    /// so a resource nobody granted is a set of endpoints that answer 403 to
    /// everyone, and nothing anywhere fails at the point the omission is made.
    /// A resource with no grants is a legitimate state as far as the schema is
    /// concerned; it just means the feature is unusable.
    ///
    /// Reading the migrations as text is crude, and it is the only way to check
    /// this without a database: the grants live in SQL, and the enum lives in
    /// Rust, and nothing else compares them.
    #[test]
    fn every_admin_resource_is_granted_to_super_admin() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut sql = String::new();
        for entry in std::fs::read_dir(&dir).expect("migrations directory") {
            let path = entry.expect("migration entry").path();
            if path.extension().is_some_and(|e| e == "sql") {
                sql.push_str(&std::fs::read_to_string(&path).expect("migration file"));
                sql.push('\n');
            }
        }

        // Two shapes are used across the migrations: `SELECT id, <resource>,
        // <action> FROM admin_roles WHERE name = 'super_admin'` in the
        // per-feature grants, and parenthesised `(<role>, <resource>,
        // <action>)` tuples — several to a line — in the original seed.
        let mut granted: Vec<(u16, u16)> = Vec::new();

        for line in sql.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("SELECT id,") {
                let numbers: Vec<u16> = rest
                    .split(',')
                    .filter_map(|part| part.trim().parse().ok())
                    .collect();
                if numbers.len() >= 2 {
                    granted.push((numbers[0], numbers[1]));
                }
                continue;
            }
            // Comments carry things like "(resource=0)", which is not a grant.
            if line.starts_with("--") {
                continue;
            }
            for group in line.split('(').skip(1) {
                let Some(inner) = group.split(')').next() else {
                    continue;
                };
                // The role is a SQL variable (`@super_admin_id`) in the seed
                // and a literal elsewhere; either way only the last two
                // columns are the resource and the action.
                // Three columns in the seed, four where a created_at is
                // written out: either way the resource and action are the
                // second and third.
                let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
                if parts.len() < 3 {
                    continue;
                }
                if let (Ok(resource), Ok(action)) = (parts[1].parse(), parts[2].parse()) {
                    granted.push((resource, action));
                }
            }
        }

        let mut missing = Vec::new();
        for value in 0u16.. {
            let Ok(resource) = AdminResource::try_from(value) else {
                break;
            };
            for action in 0u16..=3 {
                if !granted.contains(&(value, action)) {
                    missing.push(format!("{resource} (={value}) action {action}"));
                }
            }
        }

        assert!(
            missing.is_empty(),
            "these admin resources are used by endpoints but granted to nobody, \
             so those endpoints answer 403 to every caller:\n  {}",
            missing.join("\n  ")
        );
    }
}

#[cfg(test)]
mod discount_tests {
    use super::*;

    fn discount() -> Discount {
        Discount {
            id: 1,
            company_id: 1,
            code: Some("SAVE10".to_string()),
            name: "Save 10".to_string(),
            rule: "{'percent': 10}".to_string(),
            valid_from: DateTime::from_timestamp(1_000, 0).unwrap(),
            valid_to: Some(DateTime::from_timestamp(2_000, 0).unwrap()),
            usage_limit: Some(2),
            used_count: 0,
            per_user_limit: Some(1),
            active: true,
            created: DateTime::from_timestamp(0, 0).unwrap(),
        }
    }

    fn at(ts: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(ts, 0).unwrap()
    }

    #[test]
    fn window_is_start_inclusive_end_exclusive() {
        let d = discount();
        assert!(!d.in_window(at(999)));
        assert!(d.in_window(at(1_000)));
        assert!(d.in_window(at(1_999)));
        // The end is exclusive: a discount that "runs until midnight" must not
        // still apply at midnight.
        assert!(!d.in_window(at(2_000)));
    }

    #[test]
    fn open_ended_window_never_expires() {
        let d = Discount {
            valid_to: None,
            ..discount()
        };
        assert!(d.in_window(at(i32::MAX as i64)));
    }

    #[test]
    fn usage_limit_is_respected_and_optional() {
        let mut d = discount();
        assert!(d.has_remaining_uses());
        d.used_count = 1;
        assert!(d.has_remaining_uses());
        d.used_count = 2;
        assert!(!d.has_remaining_uses());
        // Over-count (e.g. an admin lowering the limit) stays exhausted.
        d.used_count = 5;
        assert!(!d.has_remaining_uses());

        d.usage_limit = None;
        assert!(d.has_remaining_uses());
    }

    #[test]
    fn availability_needs_active_window_and_uses() {
        let d = discount();
        assert!(d.is_available(at(1_500)));

        assert!(
            !Discount {
                active: false,
                ..discount()
            }
            .is_available(at(1_500))
        );
        assert!(!discount().is_available(at(2_500)));
        assert!(
            !Discount {
                used_count: 2,
                ..discount()
            }
            .is_available(at(1_500))
        );
    }
}

#[cfg(test)]
mod bulk_message_tests {
    use super::*;

    /// The reachability report is only as good as this function: a user with an
    /// opted-in channel but no data for it (nostr flag on an OAuth account, a
    /// telegram opt-in with no linked chat) is *not* reachable, and must not be
    /// counted as if a maintenance notice would arrive.
    #[test]
    fn contact_methods_need_both_optin_and_data() {
        let mut user = User::default();
        assert!(user.contact_methods().is_empty());

        // NIP-17 needs a real Nostr key, not a synthetic OAuth identifier.
        user.contact_nip17 = true;
        user.account_type = AccountType::OAuth;
        assert!(user.contact_methods().is_empty());
        user.account_type = AccountType::Nostr;
        assert_eq!(user.contact_methods(), vec![ContactMethod::Nip17]);

        // Email opt-in without an address reaches nobody.
        user.contact_email = true;
        assert_eq!(user.contact_methods(), vec![ContactMethod::Nip17]);
        user.email = "a@b.com".into();
        assert_eq!(
            user.contact_methods(),
            vec![ContactMethod::Nip17, ContactMethod::Email]
        );

        // Telegram needs a linked chat.
        user.contact_telegram = true;
        assert_eq!(user.contact_methods().len(), 2);
        user.telegram_chat_id = Some(42);
        assert_eq!(user.contact_methods().len(), 3);

        // WhatsApp needs a verified number.
        user.contact_whatsapp = true;
        user.whatsapp_number = Some("+15551234567".to_string());
        assert_eq!(user.contact_methods().len(), 3);
        user.whatsapp_verified = true;
        assert_eq!(
            user.contact_methods(),
            vec![
                ContactMethod::Nip17,
                ContactMethod::Email,
                ContactMethod::Telegram,
                ContactMethod::Whatsapp
            ]
        );
        assert_eq!(ContactMethod::Whatsapp.to_string(), "whatsapp");
        assert_eq!(ContactMethod::Nip17.to_string(), "nip17");
        assert_eq!(ContactMethod::Email.to_string(), "email");
        assert_eq!(ContactMethod::Telegram.to_string(), "telegram");
    }

    /// "No target" and "a target whose lists are all empty" must not be
    /// confused: the first messages every customer, the second nobody.
    #[test]
    fn empty_target_is_distinct_from_empty_lists() {
        let all = BulkMessageTarget::default();
        assert!(all.is_empty());
        assert!(!all.is_explicitly_empty());

        let none = BulkMessageTarget {
            host_ids: Some(vec![]),
            ..Default::default()
        };
        assert!(!none.is_empty());
        assert!(none.is_explicitly_empty());

        let some = BulkMessageTarget {
            host_ids: Some(vec![1]),
            vm_ids: Some(vec![]),
            ..Default::default()
        };
        assert!(!some.is_empty());
        assert!(!some.is_explicitly_empty());
    }
}

/// What every peer of one device is made of.
///
/// A device's rows differ only in which interface they sit on: the key and the
/// addresses are the same in all of them, because a device working everywhere
/// on one identity is the product. Passing them once, rather than building each
/// `Tunnel` at the call site, is what stops the copies drifting apart.
#[derive(Clone, Debug, Default)]
pub struct VpnPeerTemplate {
    /// The account this allocation belongs to.
    pub user_id: u64,
    /// The interface name a route server sees, not the customer's label.
    pub name: String,
    /// The public half the client generated. LNVPS never holds the other.
    pub peer_pubkey: Vec<u8>,
    /// The one address, valid on every interface the service terminates.
    pub address4: Option<String>,
    pub address6: Option<String>,
}

#[cfg(test)]
mod line_item_addon_tests {
    use super::*;

    fn li(id: u64, parent: Option<u64>) -> SubscriptionLineItem {
        SubscriptionLineItem {
            id,
            subscription_id: 1,
            subscription_type: LineItemType::Vps,
            name: String::new(),
            description: None,
            amount: 0,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: parent,
        }
    }

    /// Add-ons of add-ons are found, independent lines are not, and a parent
    /// cycle terminates.
    #[test]
    fn with_addons_walks_the_tree_once() {
        let items = vec![
            li(1, None),
            li(2, Some(1)),
            li(3, Some(2)),
            li(4, None),
            li(5, Some(4)),
        ];
        let mut got = SubscriptionLineItem::with_addons(&items, 1);
        got.sort();
        assert_eq!(got, vec![1, 2, 3]);
        assert_eq!(SubscriptionLineItem::with_addons(&items, 4), vec![4, 5]);

        let cycle = vec![li(1, Some(2)), li(2, Some(1))];
        let mut got = SubscriptionLineItem::with_addons(&cycle, 1);
        got.sort();
        assert_eq!(got, vec![1, 2]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, sqlx::Type, Serialize, Deserialize)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum VmAddonKind {
    Snapshot = 0,
}

impl Display for VmAddonKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            VmAddonKind::Snapshot => write!(f, "snapshot"),
        }
    }
}

impl FromStr for VmAddonKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "snapshot" => Ok(VmAddonKind::Snapshot),
            _ => Err(anyhow!("unknown VM add-on kind: {s}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum IpProviderKind {
    #[default]
    Ovh = 0,
    Mock = u16::MAX,
}

impl Display for IpProviderKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            IpProviderKind::Ovh => write!(f, "ovh"),
            IpProviderKind::Mock => write!(f, "mock"),
        }
    }
}

#[derive(FromRow, Clone, Debug)]
pub struct IpProvider {
    pub id: u64,
    pub name: String,
    pub kind: IpProviderKind,
    pub enabled: bool,
    pub url: String,
    pub token: EncryptedString,
    pub subsidiary: String,
    pub rir: String,
    pub gateway: String,
    pub access_policy_id: Option<u64>,
    pub approval_required: bool,
    pub monthly_spend_cap: u64,
    pub currency: String,
    pub enable_ranges_on_delivery: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum IpWhenNoIp {
    #[default]
    Reject = 0,
    OrderAndWait = 1,
}

#[derive(FromRow, Clone, Debug, PartialEq, Default)]
pub struct IpProviderRegion {
    pub id: u64,
    pub provider_id: u64,
    pub region_id: u64,
    pub country: Option<String>,
    pub destination: Option<String>,
    pub prefix_len: u16,
    pub quantity: u32,
    pub auto_threshold: Option<u64>,
    pub enabled: bool,
    pub when_no_ip: IpWhenNoIp,
    pub sell_without_capacity: bool,
    pub wait_refund_hours: u32,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct VmIpWait {
    pub id: u64,
    pub vm_id: u64,
    pub region_id: u64,
    pub ip4_needed: u16,
    pub ip_order_id: Option<u64>,
    pub released: bool,
    pub created: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum VmMigrationState {
    #[default]
    InProgress = 0,
    Completed = 1,
    RolledBack = 2,
    Failed = 3,
}

#[derive(FromRow, Clone, Debug, PartialEq, Default)]
pub struct VmMigration {
    pub id: u64,
    pub vm_id: u64,
    pub source_host_id: u64,
    pub source_disk_id: u64,
    pub target_host_id: u64,
    pub target_disk_id: u64,
    pub state: VmMigrationState,
    pub phase: String,
    pub options: String,
    pub old_ips: Option<String>,
    pub source_retained: bool,
    pub needs_attention: bool,
    pub source_was_running: bool,
    pub flipped: bool,
    pub bytes_copied: u64,
    pub bytes_sent: Option<u64>,
    pub checksum: Option<String>,
    pub error: Option<String>,
    pub initiated_by: Option<u64>,
    pub created: DateTime<Utc>,
    pub finished: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, sqlx::Type, Serialize, Deserialize, Default)]
#[repr(u16)]
#[serde(rename_all = "snake_case")]
pub enum IpOrderState {
    #[default]
    AwaitingApproval = 0,
    Approved = 1,
    Ordering = 2,
    Ordered = 3,
    Delivered = 4,
    Failed = 5,
    Rejected = 6,
}

impl IpOrderState {
    pub fn is_in_flight(&self) -> bool {
        matches!(
            self,
            IpOrderState::AwaitingApproval
                | IpOrderState::Approved
                | IpOrderState::Ordering
                | IpOrderState::Ordered
        )
    }

    pub fn is_spent(&self) -> bool {
        matches!(
            self,
            IpOrderState::Ordering | IpOrderState::Ordered | IpOrderState::Delivered
        )
    }
}

impl Display for IpOrderState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            IpOrderState::AwaitingApproval => write!(f, "awaiting_approval"),
            IpOrderState::Approved => write!(f, "approved"),
            IpOrderState::Ordering => write!(f, "ordering"),
            IpOrderState::Ordered => write!(f, "ordered"),
            IpOrderState::Delivered => write!(f, "delivered"),
            IpOrderState::Failed => write!(f, "failed"),
            IpOrderState::Rejected => write!(f, "rejected"),
        }
    }
}

impl FromStr for IpOrderState {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "awaiting_approval" => Ok(IpOrderState::AwaitingApproval),
            "approved" => Ok(IpOrderState::Approved),
            "ordering" => Ok(IpOrderState::Ordering),
            "ordered" => Ok(IpOrderState::Ordered),
            "delivered" => Ok(IpOrderState::Delivered),
            "failed" => Ok(IpOrderState::Failed),
            "rejected" => Ok(IpOrderState::Rejected),
            _ => Err(anyhow!("unknown ip order state: {}", s)),
        }
    }
}

#[derive(FromRow, Clone, Debug, PartialEq, Default)]
pub struct IpOrder {
    pub id: u64,
    pub provider: String,
    pub region_id: u64,
    pub idempotency_key: Option<String>,
    pub country: Option<String>,
    pub destination: Option<String>,
    pub prefix_len: u16,
    pub quantity: u32,
    pub state: IpOrderState,
    pub provider_order_id: Option<String>,
    pub cost: u64,
    pub currency: String,
    pub auto: bool,
    pub requested_by: Option<u64>,
    pub approved_by: Option<u64>,
    pub approved_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub created: DateTime<Utc>,
    pub ordered_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct IpOrderRange {
    pub id: u64,
    pub ip_order_id: u64,
    pub ip_range_id: u64,
    pub cidr: String,
    pub released_at: Option<DateTime<Utc>>,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct IpOrderAudit {
    pub id: u64,
    pub ip_order_id: u64,
    pub event: String,
    pub detail: Option<String>,
    pub actor_user_id: Option<u64>,
    pub created: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct VmAddonPrice {
    pub id: u64,
    pub region_id: u64,
    pub kind: VmAddonKind,
    pub currency: String,
    pub monthly_amount: u64,
    pub max_quantity: u32,
    pub enabled: bool,
    pub created: DateTime<Utc>,
}

#[derive(FromRow, Clone, Debug, PartialEq)]
pub struct VmAddon {
    pub id: u64,
    pub vm_id: u64,
    pub kind: VmAddonKind,
    pub quantity: u32,
    pub subscription_line_item_id: u64,
    pub created: DateTime<Utc>,
}
