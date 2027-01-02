# LNVPS Admin API Endpoints

Admin API request/response format reference for LLM consumption.

## Enums

**DiskType**: `"hdd"`, `"ssd"`
**DiskInterface**: `"sata"`, `"scsi"`, `"pcie"`
**VmRunningStates**: `"unknown"`, `"running"`, `"stopped"`, `"creating"`
**AdminVmHistoryActionType**: `"created"`, `"started"`, `"stopped"`, `"restarted"`, `"deleted"`, `"expired"`,
`"renewed"`, `"reinstalled"`, `"state_changed"`, `"payment_received"`, `"configuration_changed"`,
`"transferred"`
**AdminPaymentMethod**: `"lightning"`, `"revolut"`, `"paypal"`, `"stripe"`
**VmHostKind**: `"proxmox"`, `"libvirt"`
**CostPlanIntervalType**: `"hour"`, `"day"`, `"month"`, `"year"`
**ApiOsDistribution**: `"ubuntu"`, `"debian"`, `"centos"`, `"fedora"`, `"freebsd"`, `"opensuse"`, `"archlinux"`,
`"redhatenterprise"`, `"almalinux"`, `"rockylinux"`, `"alpine"`, `"nixos"`, `"openbsd"`, `"netbsd"`, `"gentoo"`,
`"voidlinux"`
**IpRangeAllocationMode**: `"random"`, `"sequential"`, `"slaac_eui64"`
**NetworkAccessPolicyKind**: `"static_arp"`
**RouterKind**: `"mikrotik"`, `"ovh_additional_ip"`, `"linux_ssh"`
**AdminUserRole**: `"super_admin"`, `"admin"`, `"read_only"`
**AdminUserStatus**: `"active"`, `"suspended"`, `"deleted"`
**SubscriptionPaymentType**: `"purchase"`, `"renewal"`, `"upgrade"`
**LineItemType**: `"ip_range"`, `"asn_sponsoring"`, `"dns_hosting"`, `"vps"`
**InternetRegistry**: `"arin"`, `"ripe"`, `"apnic"`, `"lacnic"`, `"afrinic"`
**CpuMfg**: `"unknown"`, `"intel"`, `"amd"`, `"apple"`, `"nvidia"`, `"arm"`
**CpuArch**: `"unknown"`, `"x86_64"`, `"arm64"`
**CpuFeature**: `"SSE"`, `"SSE2"`, `"SSE3"`, `"SSSE3"`, `"SSE4_1"`, `"SSE4_2"`, `"AVX"`, `"AVX2"`, `"FMA"`, `"F16C"`,
`"AVX512F"`, `"AVX512VNNI"`, `"AVX512BF16"`, `"AVXVNNI"`, `"NEON"`, `"SVE"`, `"SVE2"`, `"AES"`, `"SHA"`, `"SHA512"`,
`"PCLMULQDQ"`, `"RNG"`, `"GFNI"`, `"VAES"`, `"VPCLMULQDQ"`, `"VMX"`, `"NestedVirt"`, `"AMX"`, `"SME"`, `"SGX"`, `"SEV"`,
`"TDX"`, `"EncodeH264"`, `"EncodeHEVC"`, `"EncodeAV1"`, `"EncodeVP9"`, `"EncodeJPEG"`, `"DecodeH264"`, `"DecodeHEVC"`,
`"DecodeAV1"`, `"DecodeVP9"`, `"DecodeJPEG"`, `"DecodeMPEG2"`, `"DecodeVC1"`, `"VideoScaling"`, `"VideoDeinterlace"`,
`"VideoCSC"`, `"VideoComposition"`
**GpuMfg**: `"none"`, `"nvidia"`, `"amd"`

## Authentication

```
Authorization: Nostr <base64-encoded-event>
```

## Response Formats

**Single item**: `{"data": T}`
**Paginated list**: `{"data": T[], "total": number, "limit": number, "offset": number}`

## Endpoints

### Capabilities

```
GET /api/admin/v1/capabilities
```

Required Permission: any admin permission. No side effects.

Returns a stable marker of optional features, so a client does not have to
probe for them. Servers without this route answer `404`.

```json
{"data": {"vm_migrate": {"version": 2, "options": ["ip_policy", "keep_source", "target_disk_id", "dry_run", "timeout_secs_per_gb"]}}}
```

### User Management

#### List Users

```
GET /api/admin/v1/users
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `search`: string (optional) - user pubkey (hex format)

Required Permission: `users::view`

#### Find User by Email

```
GET /api/admin/v1/users/by-email?email={email}
```

Query Parameters:

- `email`: string (required) - the user's email address (case-insensitive; matched via an indexed SHA-256 hash)

Required Permission: `users::view`

Returns the matching `AdminUserInfo`, or a `"User not found"` error if no user has that email.

#### Get User Details

```
GET /api/admin/v1/users/{id}
```

Required Permission: `users::view`

Returns complete user information including VM count, admin status, `account_type`
(`nostr`, `oauth` or `webauthn`) and `passkey_count` (number of registered
passkeys).

#### Get User Tax Treatment

```
GET /api/admin/v1/users/{id}/tax
```

Required Permission: `users::view`

What tax this user attracts **right now**, computed by the same code that prices
a sale. This answers "what would we charge them today", which is the question
asked when a customer disputes VAT or has just added a VAT number. What they
*were* charged is stored on each payment and is not this.

A rate is not a property of a user: it is determined per seller company, because
the seller's country is half of the rule. The response therefore carries one
determination per company.

```json
{
  "rates_loaded": true,
  // false when the EU rate table has not loaded (no network at startup, or the
  // feed is down). Every `rate` is then 0.0, because an unknown country falls
  // back to zero — do NOT present that as "this customer pays no VAT".
  // `treatment` stays correct either way.
  "determinations": [
    {
      "company_id": 1,
      "company_name": "LNVPS IE",
      "seller_country": "IRL",
      // From the company's VAT number when it has one, else its country
      "rate": 0.0,
      "treatment": "reverse_charge",
      // domestic | oss_b2c | reverse_charge | out_of_scope | undetermined_default
      "place_of_supply": "DEU",
      "vat_number": "DE123456789",
      "declared_country": "DEU",
      "geo_country": "DEU"
    }
  ]
}
```

**Read `treatment`, not just `rate`.** A `0.0` means different things: a
`reverse_charge` (EU business supplying its VAT number cross-border) and an
`out_of_scope` (non-EU customer, or a seller outside the EU VAT area) are both
zero-rated for unrelated reasons, and `undetermined_default` means no customer
country was known and the seller's own rate was applied as a fallback.

#### Update User

```
PATCH /api/admin/v1/users/{id}
```

Required Permission: `users::update`

#### Delete User (Purge)

```
DELETE /api/admin/v1/users/{id}
```

Required Permission: `users::delete`

Permanently purges a user and all of their associated data (soft-deleted VMs and
their history/IP/firewall records and 1:1 custom templates, SSH keys,
subscriptions and payments, referral records, Nostr domains, passkeys and saved
payment methods). This action is irreversible.

The request is rejected if the user still has any live (non-deleted) VMs — delete
those first so the hypervisor resources are released. Admins cannot delete their
own account.

#### List User Passkeys

```
GET /api/admin/v1/users/{id}/passkeys
```

Required Permission: `users::view`

Lists the WebAuthn passkeys (credentials) registered to a user. Credential
material is never returned — only metadata needed to identify and revoke a
device.

Response:

```json
{
  "data": [
    {
      "id": 42,
      "name": "iPhone",
      "cred_id": "a1b2c3…",
      "created": "2026-07-20T00:00:00Z",
      "last_used": "2026-07-21T09:30:00Z"
    }
  ]
}
```

- `id`: passkey database id (used to revoke it)
- `name`: optional user-facing device label
- `cred_id`: hex-encoded raw credential id
- `created`: registration time
- `last_used`: last authentication time (null if never used)

Returns `404` if the user does not exist.

#### Get User Credit Balance

```
GET /api/admin/v1/users/{id}/credit
```

Required Permission: `account_credit::view`

The user's account credit balance.

```json
{
  "data": {
    "user_id": 42,
    "balance": 5000000,
    "currency": "BTC",
    "auto_apply": true,
    "balances": [
      { "balance": 5000000, "currency": "BTC" },
      { "balance": 2500, "currency": "EUR" }
    ]
  }
}
```

- `balance`, `currency`: the BTC balance only (kept for older clients), 0 if none.
- `balances`: one entry per currency the user holds a balance in, each in minor
  units of its currency. Credit is per currency and never converted when held.
- `balance`: minor units of `currency` (msat for BTC). Never negative.
- `currency`: the balance's base currency. A quote converts it into the
  payment currency at the current rate.
- `auto_apply`: whether the customer opted into spending the balance against
  quotes automatically.

A user who has never topped up returns a zero row, not a 404.

#### Adjust User Credit

```
PATCH /api/admin/v1/users/{id}/credit
```

Required Permission: `account_credit::update`

Shifts the balance and records the movement in the ledger. The request body
is `{ "currency": "EUR", "delta": 5000, "kind": "topup", "note": "goodwill grant" }`.
`currency` is optional (default `BTC`) and names the balance to adjust; an unknown
currency is refused (`400`). `delta` is signed minor units of that currency (msat
for BTC; positive credits, negative claws back) and `kind` is
one of `topup`, `refund`, `admin`; a negative delta must use `admin`. Refuses
(`400`) a delta of 0, an unknown `kind`, a negative `topup`/`refund`, or a
clawback larger than the balance not held by pending orders. The response is the updated row in the same
shape as the GET.

#### List User Credit Ledger

```
GET /api/admin/v1/users/{id}/credit/events
```

Required Permission: `account_credit::view`

The append-only ledger behind the balance, newest first, paginated with the
standard `limit`/`offset`. Pass `currency` (e.g. `EUR`) to list only that
currency's rows; `total` then counts only those rows. Each row:

```json
{
  "data": [
    {
      "id": 7,
      "kind": "spend",
      "amount": -1000000,
      "currency": "BTC",
      "subscription_payment_id": "a1b2c3…",
      "note": null,
      "created": "2026-10-15T12:00:00Z"
    }
  ],
  "total": 7,
  "limit": 50,
  "offset": 0
}
```

#### Rebook BTC Refund Credit

```
POST /api/admin/v1/credit/rebook_btc_refunds
```

Required Permission: `account_credit::update`

One-off correction for owner-delete refunds that were credited in BTC to
subscriptions billed in another currency. For each such `refund` ledger event
(BTC, created at or after `since`, default 2026-11-02T10:39:24Z) it debits the
BTC credit and credits the billing currency at the original payment's stored
`rate`. **Dry run by default**: pass `dry_run=false` (query) to apply. A refund
whose BTC has already been spent is reported with `btc_already_spent: true` and
left alone. Applied refunds are marked in their metadata and never rebooked twice.

```json
{
  "data": {
    "dry_run": true,
    "lines": [
      {
        "user_id": 12,
        "refund_id": "a1b2c3…",
        "btc_amount": 6250000,
        "billing_currency": "EUR",
        "billing_amount": 500,
        "btc_already_spent": false,
        "rebooked": false
      }
    ]
  }
}
```

A deposit that reaches an on-chain or FixedFloat address after its order was
purged is credited here as a `topup` row whose `note` is
`<txid>:<vout>: late on-chain payment after the order was removed`. When an
unpaid VM, subscription or app deployment is hard deleted, the receive
addresses of its on-chain and FixedFloat payments are kept in the
`onchain_address_owner` table (user, subscription, payment, VM, quoted amount),
so a later deposit still has an owner. The deposit is credited in BTC for the
exact amount received, once per outpoint, when it confirms. The customer is told
when it is first seen and again when it is credited; admins get a notification
on every credit, and instead of the customer when the customer has no email or
nostr key. A deposit to an address that was never ours is ignored.

- `kind`: `topup`, `spend`, `refund` or `admin`. `amount` is the signed change
  to the balance: `spend` rows are negative, `topup` and `refund` positive,
  `admin` either.
- `subscription_payment_id`: the payment the row is about, for `spend`; null
  otherwise. A VM refund that returns credit writes a `refund` row whose
  `note` names the payment.
- The balance always equals the ledger sum, so a mismatch is a bug and worth
  reporting.

#### Revoke User Passkey

```
DELETE /api/admin/v1/users/{id}/passkeys/{passkey_id}
```

Required Permission: `users::update`

Revokes a single passkey from a user's account.

- Returns `404` if the passkey does not belong to the user.
- Refuses (`400`) to remove the **last** passkey of a passwordless
  (`webauthn`) account, since that would permanently lock the user out. Add
  another login factor first, or leave at least one passkey.

#### Bulk Message Customers

```
POST /api/admin/v1/users/bulk-message
```

Dispatch a bulk message job to customers, delivered over each user's own contact preferences. The job is processed
asynchronously by the worker system.

Request body:

```json
{
  "subject": "Message subject",
  "message": "Message content",
  "target": {
    "user_ids": [1, 2],
    "vm_ids": [10],
    "host_ids": [1],
    "region_ids": [1]
  },
  "dry_run": false
}
```

`target` is optional; when omitted the message goes to **all active customers**. Each field of `target` is optional too,
and every populated field contributes recipients:

| Field | Selects |
|---|---|
| `user_ids` | Exactly these users, whether or not they currently own a VM |
| `vm_ids` | Owners of these VMs (deleted VMs select nobody) |
| `host_ids` | Owners of any non-deleted VM on these hosts |
| `region_ids` | Owners of any non-deleted VM in these regions |

The resulting sets are **unioned and de-duplicated by user**, so an owner of several affected VMs is messaged once. A
`target` that contains only *empty* lists (e.g. `{"host_ids": []}`) is rejected with `400` rather than being treated as
"everyone".

Set `dry_run: true` to resolve the recipient list and return it **without sending anything** — bulk messaging is
irreversible, so this is the way to check the blast radius first.

Response:

```json
{
  "data": {
    "job_dispatched": true,
    "job_id": "1234567890-bulk-message",
    "recipient_count": 17,
    "reachable_count": 13,
    "channel_counts": {
      "email": 11,
      "nip17": 6
    },
    "unreachable_users": [
      {
        "user_id": 42,
        "billing_name": "Some Customer"
      }
    ]
  }
}
```

- `recipient_count` — users the target resolved to.
- `reachable_count` — how many of those have at least one usable contact method.
- `channel_counts` — recipients per contact method (`email`, `nip17`, `telegram`, `whatsapp`); a user opted into several
  channels counts once per channel.
- `unreachable_users` — users the target matched that have **no** contact method at all. They are reported rather than
  silently skipped; nothing is sent to them.
- On a dry run, `job_dispatched` is `false` and `job_id` is `null`; the counts are populated identically.

**Note:** For a real send the endpoint dispatches a work job and returns immediately. The admin user receives a
completion notification over their own contact preferences when the job finishes, listing sent / failed / unreachable /
matched counts and the ids of the unreachable users. The same summary is published as the job result on
`GET /api/admin/v1/jobs/feedback`.

**Active customers** (the default target) are users with at least one non-deleted VM (`vm.deleted = false`).

**Message delivery** goes to *every* channel the user has both opted into and supplied data for, and that the server has
configured:

- Email — `contact_email = true` and an email address on file (needs SMTP configured)
- NIP-17 DM — `contact_nip17 = true` on a native Nostr account (needs Nostr configured)
- Telegram — `contact_telegram = true` and a linked chat
- WhatsApp — `contact_whatsapp = true` and a verified number

Required Permission: `users::update`

Body (all optional):

```json
{
  "email": "string",
  "contact_nip17": boolean,
  "contact_email": boolean,
  "country_code": "string",
  "billing_name": "string",
  "billing_address_1": "string",
  "billing_address_2": "string",
  "billing_city": "string",
  "billing_state": "string",
  "billing_postcode": "string",
  "billing_tax_id": "string",
  "geo_country_code": "string",
  // ISO 3166-1 alpha-3; empty string clears. Editing geo bumps geo_updated
  "geo_ip": "string",
  // empty string clears
  "admin_role": "super_admin"
  // AdminUserRole enum or null
}
```

### VM Management

#### List VMs

```
GET /api/admin/v1/vms
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `user_id`: number (optional)
- `host_id`: number (optional)
- `pubkey`: string (optional) - hex format
- `region_id`: number (optional)
- `include_deleted`: boolean (optional) - default false

Required Permission: `virtual_machines::view`

Returns paginated list of VMs with complete host and region information. All VMs are guaranteed to have valid host and
region associations - missing references will result in an error.

#### Get VM Details

```
GET /api/admin/v1/vms/{id}
```

Required Permission: `virtual_machines::view`

Returns detailed VM information with complete host and region data. The VM must have valid host and region associations.

The response includes a `subscription` field (type: `AdminSubscriptionInfo`) when the VM is linked to a subscription. This object contains:
- `id` — subscription ID
- `user_id` / `user_pubkey` — owning user's ID and hex-encoded Nostr pubkey
- `is_active` — whether the subscription is currently active
- `interval_amount` / `interval_type` — billing interval
- `currency` — billing currency
- `payment_count` — total number of payments made
- `line_items` — array of `AdminSubscriptionLineItemInfo` objects (see [Subscription Line Item response shape](#subscription-line-item-response-shape))

Example (abbreviated):
```json
{
  "data": {
    "id": 42,
    "subscription": {
      "id": 7,
      "is_active": true,
      "interval_amount": 1,
      "interval_type": "month",
      "currency": "USD",
      "payment_count": 3,
      "line_items": [{
        "id": 12,
        "subscription_type": "vps",
        "amount": 999,
        "setup_amount": 0,
        "configuration": null,
        "resource": { "type": "vps", "vm_id": 42 }
      }]
    }
  }
}
```

`subscription` is `null`/omitted if no subscription is linked to the VM.

#### Bulk Load VM Status

```
POST /api/admin/v1/vms/status
```

Required Permission: `virtual_machines::view`

Request body:

```json
{
  "ids": [1, 2, 3]
}
```

Loads specific VMs by id in one call. Returns an array of the same `AdminVmInfo`
objects as [Get VM Details](#get-vm-details) (including `running_state`,
`traffic` and `subscription`), in request order.

POST is used rather than GET so a long id list travels in the body instead of
the query string.

- Maximum **100** ids per request (400 otherwise)
- Duplicate ids are collapsed
- Ids that do not resolve to a VM are omitted from the response rather than
  failing the whole batch, so the array may be shorter than `ids`
- Deleted VMs are returned (with `deleted: true`)

Response:

```json
{
  "data": [
    { "id": 1, "running_state": { "state": "running", "cpu_usage": 0.12 } },
    { "id": 3, "running_state": null }
  ]
}
```

#### Create VM for User

```
POST /api/admin/v1/vms
```

Required Permission: `virtual_machines::create`

Creates a VM for a specific user (admin action). The VM creation is processed asynchronously via the work job system.

Body:

```json
{
  "user_id": number,
  // Required - Target user ID
  "template_id": number,
  // Required - VM template ID
  "image_id": number,
  // Required - OS image ID
  "ssh_key_id": number,
  // Required - SSH key ID (must belong to user)
  "ref_code": "string",
  // Optional - Referral code
  "reason": "string",
  // Optional - Admin reason for audit trail
  "host_id": number
  // Optional - Place the VM on this host instead of the least-loaded one
}
```

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

**Validation:**

- User must exist
- Template must exist
- Image must exist
- SSH key must exist and belong to the specified user
- `host_id`, when given, must be a host in the template's region that is not deleted. It may be disabled: pinning is how an admin places a VM on a host kept out of customer placement. The job still fails if that host has no room for the template.

**Asynchronous Processing:** This endpoint dispatches a `CreateVm` work job for distributed processing. The operation
returns immediately with a job ID. The VM creation is handled by the provisioner and includes full audit logging with
admin action metadata.

#### Create Custom-Spec VM for User

```
POST /api/admin/v1/vms/custom
```

Required Permission: `virtual_machines::create`

Creates a VM from an arbitrary spec (rather than a fixed template) for a specific user, billed against a custom pricing
plan. Same spec fields as the customer endpoint `POST /api/v1/vm/custom-template`; the region comes from `pricing_id`.
Processed asynchronously via the work job system.

Body:

```json
{
  "user_id": number,
  // Required - Target user ID
  "pricing_id": number,
  // Required - Custom pricing plan ID (decides region and currency)
  "cpu": number,
  // Required - vCPU cores
  "memory": number,
  // Required - Memory in bytes
  "disk": number,
  // Required - Disk size in bytes
  "disk_type": "hdd" | "ssd",
  // Required
  "disk_interface": "sata" | "scsi" | "pcie",
  // Required
  "cpu_mfg": "string",
  // Optional - e.g. "intel", "amd"; omitted means any
  "cpu_arch": "string",
  // Optional - e.g. "x86_64", "arm64"; omitted means any
  "cpu_feature": ["string"],
  // Optional - required CPU features, e.g. ["AVX2"]; empty means any
  "ip4_count": number,
  // Optional - IPv4 addresses to assign, default 1; must be within the plan's range
  "ip6_count": number,
  // Optional - IPv6 addresses to assign, default 1; must be within the plan's range
  "transfer_gb": number,
  // Optional - Monthly transfer in GB, default the plan's transfer_gb; must be within the plan's range
  "network_mbps": number,
  // Optional - Network speed in Mbit/s, default the plan's network_mbps; must be within the plan's range
  "image_id": number,
  // Required - OS image ID
  "ssh_key_id": number,
  // Required - SSH key ID (must belong to user)
  "ref_code": "string",
  // Optional - Referral code
  "reason": "string"
  // Optional - Admin reason for audit trail
}
```

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

**Validation:**

- Unknown `disk_type`, `disk_interface`, `cpu_mfg`, `cpu_arch` or `cpu_feature` values are rejected with `400` before any
  lookup — they are never defaulted
- Unknown *keys* are ignored, not rejected: a misspelled optional field (e.g. `cpu_ar` instead of `cpu_arch`) is dropped
  and that field falls back to "any". Check spelling of optional fields
- User, custom pricing plan and image must exist
- SSH key must exist and belong to the specified user
- Spec range limits, pricing enabled/expiry, image architecture compatibility and host capacity are enforced when the job
  runs (same checks as a customer custom order), so those failures surface on the job, not the request

**Asynchronous Processing:** dispatches a `CreateCustomVm` work job. Like the template path, the VM is created unpaid
(expired) and logged with admin action metadata.

#### Transfer VM

```
POST /api/admin/v1/vms/{id}/transfer
```

Required Permission: `virtual_machines::update`

Transfers ownership of a VM to another user account (e.g. for account recovery).
Atomically moves the VM and its billing subscription to the target user and
clears the old owner's SSH key from the VM. The transfer is recorded in VM
history.

Request body:

```json
{
  "user_id": 456,
  "reason": "Account recovery"
}
```

- `user_id` (required) — the target user account id.
- `reason` (optional) — free-text reason recorded in the audit log.

Returns `409` if the VM is deleted or already belongs to the target user, and
`404` if the target user does not exist.

#### Migrate VM

```
POST /api/admin/v1/vms/{id}/migrate
```

The request body rejects unknown fields with `422`. Clients can discover the
supported options first with `GET /api/admin/v1/capabilities` (see
[Capabilities](#capabilities)).

Required Permission: `virtual_machines::update`

Moves a VM to another host. Request body:

```json
{
  "target_host_id": 3,
  "live": true,
  "reason": "Draining host 2 for maintenance",
  "ip_policy": "keep",
  "keep_source": true,
  "target_disk_id": 12,
  "timeout_secs_per_gb": 60,
  "dry_run": false
}
```

- `target_host_id` (required): host to move the VM onto.
- `live` (optional, default `false`): attempt an online migration. When
  `false`, a running VM is stopped, migrated and started again on the
  destination. Only used for a hypervisor migration (see below).
- `reason` (optional): free-text reason recorded in the audit log.
- `ip_policy` (optional, default `keep`): `keep` keeps every address and is
  refused when one of the VM's ranges is not in the target host's region.
  `reassign` gives the VM new addresses from the target region: this changes
  the customer's IPs and is only accepted when the VM changes region.
- `keep_source` (optional, default `true`): after a copy, keep the stopped
  source copy for manual deletion. `false` deletes it once the VM runs on the
  destination with nothing flagged.
- `target_disk_id` (optional): storage pool on the target host. Default: the
  pool of the same name for a hypervisor migration, otherwise the pool with
  the most free space.
- `timeout_secs_per_gb` (optional, default `60`): copy timeout per GB of
  disk, on top of a 900s base.
- `dry_run` (optional, default `false`): return the plan and do nothing.

Two methods, chosen from the host kinds and regions:

| From | To | Method |
|---|---|---|
| `proxmox` | `proxmox`, same region | `hypervisor` (`qm migrate`, as before) |
| `proxmox` | `proxmox`, other region | `copy_and_adopt` |
| `libvirt` | `proxmox` | `copy_and_adopt` |
| `marketplace_node` | `proxmox` | `copy_and_adopt` |
| anything else | | refused |

`copy_and_adopt` is an offline copy: the VM is stopped on the source, its
primary disk is streamed to the target and imported into a new VM built from
the database like a fresh spawn (same MAC, cloud-init regenerated, OVMF with a
new EFI disk, virtio-scsi, serial console). The SHA-256 and byte count of what
the source sent must match what the target wrote. Only then does `vm.host_id`
change, the source copy is stopped with autostart off, the firewall and DNS are
re-applied and the VM is started on the target. Only Linux images are copied.
A disk with a backing file is refused.

Failure before the switch-over removes the half-made copy, frees any new
addresses and restarts the VM on the source (migration state `rolled_back`).
Failure after it leaves the VM on the target and flags the migration
(`needs_attention`), and the source copy is never deleted in that case. Only
one migration of a VM runs at a time; an attempt older than its timeout plus
one hour is treated as abandoned on the next request. The placement poller
leaves a VM alone while it migrates and ignores a retained source copy.

Every phase is written to VM history as `migration_progress` (metadata
`migration_id`, `phase`) and the move as `migrated`. With `reassign`, the
migrated entry lists `reassigned` old and new addresses and the owner is
notified of the new ones.

**Response** (queued):

```json
{
  "data": {
    "job_id": "1730000000000-0",
    "plan": { "...": "as below" }
  }
}
```

**Response** (`dry_run: true`):

```json
{
  "data": {
    "dry_run": true,
    "plan": {
      "vm_id": 42,
      "source_host_id": 7,
      "source_host_kind": "marketplace_node",
      "source_region_id": 2,
      "target_host_id": 3,
      "target_host_kind": "proxmox",
      "target_region_id": 1,
      "method": "copy_and_adopt",
      "ip_policy": "reassign",
      "keep_source": true,
      "target_disk_id": 12,
      "target_storage": "local-zfs",
      "disk_bytes": 85899345920,
      "estimated_seconds": 1639,
      "transfer_timeout_seconds": 5700,
      "ip_changes": [{ "old_ip": "185.18.221.70", "new_ip": null, "range_id": null }],
      "warnings": ["..."],
      "refusals": []
    }
  }
}
```

`refusals` lists every reason the migration would not run; a request without
`dry_run` and with any refusal returns `409` with them joined. `new_ip` is only
known once the job allocates it. `estimated_seconds` assumes 50 MB/s.

The endpoint returns `409` when the VM is deleted, already on the target host,
the target host is disabled (except for a dry run), or the plan has refusals,
and `404` when the host does not exist.

#### Start VM

```
POST /api/admin/v1/vms/{id}/start
```

Required Permission: `virtual_machines::update`

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

#### Stop VM

```
POST /api/admin/v1/vms/{id}/stop
```

Required Permission: `virtual_machines::update`

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

#### Update VM

```
PATCH /api/admin/v1/vms/{id}
```

Required Permission: `virtual_machines::update`

Body (all optional):

```json
{
  "disabled": boolean,  // Enable/disable the VM
  "admin_notes": "string | null",  // Set admin-only notes; null clears them, omit to leave unchanged
  "mac_address": "string | null"  // Set the VM's NIC MAC address; null unsets it (deleted VMs only), omit to leave unchanged
}
```

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

**Note:** The `disabled` field allows admins to disable a VM without deleting it. When the disabled state changes, a reconfigure job is dispatched to update the VM on the host (e.g., setting `link_down=1` on the network interface). The `job_id` will be empty if no changes were made. The `admin_notes` field is free-form admin-only metadata (returned as `admin_notes` on the VM info responses, never exposed to the customer API); updating it alone persists immediately without dispatching a reconfigure job (empty `job_id`).

**Deleted VMs:** database-only fields (`admin_notes`, `mac_address`) remain editable on a soft-deleted VM so its records can be cleaned up, and no job is ever dispatched for one. `disabled` is refused with `409` because it needs a host that no longer runs the VM.

**MAC address override:** `mac_address` accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` or bare hex and is stored normalised as lowercase colon-separated. Multicast/broadcast addresses (low bit of the first octet set, including the `ff:ff:ff:ff:ff:ff` "not yet provisioned" sentinel) and the all-zero address are rejected with `400`; a MAC already held by another non-deleted VM is rejected with `409`. Explicit `null` unsets the address back to the `ff:ff:ff:ff:ff:ff` sentinel; this is allowed only on a deleted VM (unsetting a live VM's MAC would strand it, and is refused with `409`). Note that a deleted VM never blocks a MAC — the in-use check ignores deleted VMs — so releasing an address before reusing it elsewhere is housekeeping, not a prerequisite. On change an `UpdateVmIp` job is dispatched per IPv4 assignment so static-ARP routers are re-pointed at the new address, and a `ConfigureVm` job applies the NIC change on the host (the returned `job_id` is the `ConfigureVm` one). Existing IPv6 assignments are **not** recalculated — an address originally derived from the old MAC by SLAAC EUI-64 keeps its value, so the guest must be configured to use it statically or the assignment replaced by hand.

#### Delete VM

```
DELETE /api/admin/v1/vms/{id}
```

Required Permission: `virtual_machines::delete`

Body (optional):

```json
{
  "reason": "string",
  "purge": false
}
```

- `reason` — optional admin reason recorded in the VM history audit trail.
- `purge` — optional. When `true`, permanently deletes the VM and **all** related
  records (history, firewall rules, IP assignments, and its subscription, line
  items and payment history) instead of soft-deleting. Requires the
  `super_admin` role — non-super-admins receive `403`. Intended for removing
  test VMs. VMs that have never been paid are always purged regardless of this
  flag.

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

#### Calculate VM Refund

```
GET /api/admin/v1/vms/{vm_id}/refund?method={payment_method}&from_date={unix_timestamp}
```

Required Permission: `virtual_machines::view`

Query Parameters:

- `method`: string (required) - Payment method: "lightning", "revolut", "paypal"
- `from_date`: number (optional) - Unix timestamp to calculate refund from (defaults to current time)

Returns calculated pro-rated refund amount for the VM based on remaining time from the specified date and payment
method.

Response:

```json
{
  "data": {
    "amount": number,
    // Refund amount in the currency
    "currency": "string",
    // Currency code (USD, EUR, etc.)
    "rate": number
    // Exchange rate used for calculation
  }
}
```

#### Process VM Refund

```
POST /api/admin/v1/vms/{vm_id}/refund
```

Required Permissions: `virtual_machines::update` **and** `payments::update`

Pays the customer's Lightning invoice from the LNVPS node, records the refund against the payments it reverses, and
queues the VM for deletion (issue #193). The payout runs in a `ProcessVmRefund` work job, because the Lightning node
lives in the worker — the response carries the job id and the outcome arrives as job feedback.

The invoice must carry an amount, and that amount may not exceed the pro-rated refund `GET /refund` quotes; a smaller
amount is allowed and is what gets recorded. The worker refuses before paying anything if the VM's paid payments cannot
absorb the refund (already fully refunded, wrong currency), or if the invoice is worth less than one minor unit of the
charged currency, so money never leaves with nowhere to book it. The refund is
booked in the currency each payment was charged in, at that payment's own frozen exchange and VAT rates, newest payment
first.

Only `lightning` is automated. `revolut` and `paypal` return `501` — issue those in the provider's own dashboard and
record them with `POST /api/admin/v1/vms/{vm_id}/payments/{payment_id}/refund`.

Body:

```json
{
  "payment_method": "lightning",
  // Optional - "lightning" (default), "revolut", "paypal"
  "refund_from_date": 1705312200,
  // Optional - Unix timestamp to calculate refund from (defaults to current time)
  "reason": "Customer requested cancellation",
  // Optional - Reason for the refund
  "lightning_invoice": "lnbc..."
  // Required when payment_method is "lightning", rejected otherwise
}
```

Response:

```json
{
  "data": {
    "job_id": "1705312200000-0"
  }
}
```

Errors: `400` for an invalid payment method, a lightning refund with no invoice, or an invoice that does not parse, has
no amount or has expired; `501` for `revolut`/`paypal`; `403` without both `virtual_machines::update` and
`payments::update`; `404` for an unknown VM.

#### Extend VM

```
PUT /api/admin/v1/vms/{id}/extend
```

Required Permission: `virtual_machines::update`

Body:

```json
{
  "days": 30,
  // Required: 1-365
  "reason": "string"
  // Optional
}
```

#### Extend All Active VMs

```
POST /api/admin/v1/vms/extend-all
```

Required Permission: `virtual_machines::bulk_update` (a fleet-wide action, granted only to `super_admin` by default)

Extends every **active** VM by the given number of days in a single request (e.g. to compensate customers for downtime). "Active" means non-deleted VMs whose subscription has been set up (paid at least once) — this **includes currently-expired VMs**, so an admin can revive a lapsed VM. Never-paid pending orders and deleted VMs are excluded at the database level and never fetched. Each extended VM is logged to its history and re-synced via a `SpawnVm` job, exactly like the single-VM extend.

Body:

```json
{
  "days": 30,
  // Required: 1-365
  "reason": "string"
  // Optional
}
```

Response:

```json
{
  "data": {
    "extended": 42,  // VMs extended
    "failed": 0      // VMs that errored during extension (see server logs)
  }
}
```

#### List VM History

```
GET /api/admin/v1/vms/{vm_id}/history
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `virtual_machines::view`

Each entry:

```json
{
  "id": 12,
  "vm_id": 1,
  "action_type": "migrated",
  "timestamp": "2025-01-01T00:00:00Z",
  "initiated_by_user": 5,
  "initiated_by_user_pubkey": "<hex>",
  "initiated_by_user_email": "user@example.com",
  "description": "VM 1 was migrated from host 1 to host 2",
  "previous_state": { "host_id": 1 },   // JSON or null - VM state before the action
  "new_state": { "host_id": 2 },        // JSON or null - VM state after the action
  "metadata": { "detected": false }     // JSON or null - extra context (reason, admin_action, payment details, ...)
}
```

`previous_state` / `new_state` / `metadata` are whatever the action recorded
(ids, states, expiry timestamps, amounts) and are `null` when the action did not
record them or the stored blob cannot be parsed. They carry no credentials.

#### Get VM History Entry

```
GET /api/admin/v1/vms/{vm_id}/history/{history_id}
```

Required Permission: `virtual_machines::view`

Returns a single entry in the shape shown above.

#### List VM Payments

```
GET /api/admin/v1/vms/{vm_id}/payments
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `payments::view`

#### Get VM Payment

```
GET /api/admin/v1/vms/{vm_id}/payments/{payment_id}
```

Required Permission: `payments::view`

#### Complete VM Payment

```
POST /api/admin/v1/vms/{vm_id}/payments/{payment_id}/complete
```

Required Permission: `payments::update`

Manually marks a VM payment as paid. Atomically sets `is_paid=true`, records `paid_at`, and extends the VM expiry by the payment's `time_value`. For upgrade payments, dispatches a `ProcessVmUpgrade` work job; otherwise dispatches `CheckVm`.

**No request body required.**

Returns the updated `AdminVmPaymentInfo`.

Errors:
- `400` if the payment is already completed
- `400` if the payment does not belong to the specified VM
- `400` if the payment ID format is invalid

#### List Refunds for a Payment

```
GET /api/admin/v1/vms/{vm_id}/payments/{payment_id}/refund
```

Required Permission: `payments::view`

Every refund recorded against this payment, and what is still refundable on it.

```json
{
  "data": {
    "payment_id": "a1b2...",
    "currency": "EUR",
    "amount": 1230,
    // gross originally charged (net + tax)
    "refunded_total": 615,
    "refundable_remaining": 615,
    "refunds": [
      // AdminVmPaymentInfo rows, oldest first, each with payment_type "Refund"
    ]
  }
}
```

#### Record a Refund

```
POST /api/admin/v1/vms/{vm_id}/payments/{payment_id}/refund
```

Required Permission: `payments::update` — **not** a VM permission. A `vm_manager`
can delete a customer's VM but cannot decide money goes back out.

Records a refund that has **already been paid out by hand** (issue #193). Nothing here
moves money — automated payouts are part 3 of that issue and `POST /vms/{id}/refund`
still answers `501`. This is the accounting record, and until it existed a refund could
not be represented at all: every earnings figure counted refunded money as revenue
forever.

Body (all fields optional):

```json
{
  "amount": 615,
  // Gross magnitude refunded (net + tax) in the refunded payment's own currency
  // and smallest unit. Defaults to everything still refundable on that payment.
  "reason": "Customer requested cancellation",
  "external_ref": "lnbc-preimage / revolut refund id / bank reference",
  // Proof the money moved. Stored on the refund row's metadata.
  "refunded_at": 1705312200
  // Unix seconds; defaults to now. This is the date the refund lands in reports,
  // so backdating one into an earlier VAT period is possible and deliberate.
}
```

The refund is stored as a `subscription_payment` row with `payment_type = "Refund"`,
`refunded_payment_id` pointing at the payment it reverses, and `amount`/`tax` holding
the **magnitude** returned (`amount` is the net slice, `tax` the VAT slice, and `amount + tax` equals the gross refunded) — the columns are unsigned, so reports subtract refund rows
rather than reading a negative number. Currency, exchange `rate`, VAT rate, country and
treatment are copied from the refunded payment (VAT is owed on what was charged, not on
today's rates), `tax` is pro-rated and rounded down, `time_value` is null so nothing is
extended, and `processing_fee` is `0` because processors do not return their fee.

A VM history entry (`refunded`) is written alongside it.

Returns the recorded `AdminVmPaymentInfo`.

Errors:
- `400` malformed payment id, `amount` of 0, invalid `refunded_at`, or an attempt to
  refund a refund
- `403` without `payments::update`
- `404` unknown payment, or a payment belonging to a different VM
- `409` payment never paid, already fully refunded, `amount` above what is still
  refundable, or this exact refund already recorded (same payment, amount, timestamp
  and admin — a resubmitted request is a conflict, not a second refund)

**Not included:** recording a refund does not delete or stop the VM. Deleting a refunded
VM stays the explicit `DELETE /api/admin/v1/vms/{id}`, so an accounting correction never
destroys a customer's machine as a side effect.

### Subscription Management

#### List Subscriptions

```
GET /api/admin/v1/subscriptions
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `user_id`: number (optional) - filter by user ID
- `search`: string (optional) - case-insensitive substring match against subscription name and description
- `status`: string (optional) - filter by active state; one of `active` or `inactive`. Omit for all
- `auto_renewal`: boolean (optional) - filter by auto-renewal flag. Omit for all

All filters are optional and combine with AND. Filtering is applied before pagination, so `total` reflects the filtered count.

Required Permission: `subscriptions::view`

Returns paginated list of subscriptions with embedded line items and payment count. Each `AdminSubscriptionInfo` includes a `user_pubkey` field (hex-encoded Nostr pubkey of the owning user) alongside `user_id`. Embedded line items use the [Subscription Line Item response shape](#subscription-line-item-response-shape).

#### Get Subscription Details

```
GET /api/admin/v1/subscriptions/{id}
```

Required Permission: `subscriptions::view`

Returns complete subscription information including all line items and payment count. Line items use the [Subscription Line Item response shape](#subscription-line-item-response-shape).

#### Create Subscription

```
POST /api/admin/v1/subscriptions
```

Required Permission: `subscriptions::create`

Request body:

```json
{
  "user_id": number,
  "name": string,
  "description": string
  (optional),
  "expires": string
  (optional,
  ISO
  8601
  datetime),
  "is_active": boolean,
  "currency": string,
  // "USD", "EUR", "BTC", etc.
  "interval_amount": number,
  "interval_type": "day"
  |
  "month"
  |
  "year",
  "setup_fee": number,
  // in cents/millisats
  "auto_renewal_enabled": boolean,
  "external_id": string
  (optional)
}
```

Response: Subscription with line items

#### Update Subscription

```
PATCH /api/admin/v1/subscriptions/{id}
```

Required Permission: `subscriptions::update`

Request body (all fields optional):

```json
{
  "name": string,
  "description": string,
  "expires": string
  (ISO
  8601
  datetime)
  or
  null,
  "is_active": boolean,
  "currency": string,
  "interval_amount": number,
  "interval_type": "day"
  |
  "month"
  |
  "year",
  "setup_fee": number,
  "auto_renewal_enabled": boolean,
  "external_id": string
}
```

Response: Updated subscription with line items

#### Extend Subscription

```
PUT /api/admin/v1/subscriptions/{id}/extend
```

Required Permission: `subscriptions::update`

Grants free time on any subscription (apps, IP ranges, ASN sponsoring, DNS hosting, VPS) — the subscription-level counterpart of `PUT /api/admin/v1/vms/{id}/extend`. No payment row is written: this is granted time, not a settlement.

Request body:

```json
{
  "days": number,
  // Required, 1-365. Added to the current expiry (or to now if the
  // subscription has no expiry yet).
  "reason": string
  // Optional, recorded in the server log.
}
```

**Note:** Time is added to the existing `expires`, so unused paid time is never lost, and an already-expired subscription is extended from where it lapsed. Granting time also sets `is_setup` and `is_active` to `true`, otherwise the lifecycle worker (which keys off those flags) would tear the resource down despite the extension. A `CheckSubscriptions` job is dispatched so the worker picks up the new expiry.

Response: Updated subscription with line items

#### Delete Subscription

```
DELETE /api/admin/v1/subscriptions/{id}
```

Required Permission: `subscriptions::delete`

Request body (optional):

```json
{
  "purge": false
  // Optional (default false). Permanently remove the subscription along with
  // its line items and payment history, bypassing the paid-payments guard.
  // super_admin only.
}
```

**Note:** Without `purge`, a subscription with paid payments cannot be deleted — the request returns an error naming the paid-payment count. `purge: true` requires the `super_admin` role (`403` otherwise, checked before the lookup) and cascades line items and payments. It is refused while a VM or app deployment still references one of the subscription's line items — delete those resources first.

Response:

```json
{
  "data": {
    "deleted": true
  }
}
```

#### Subscription Line Item response shape

`AdminSubscriptionLineItemInfo` objects (returned by the line-item endpoints below and embedded in subscription/VM responses) have the form:

```json
{
  "id": number,
  "subscription_id": number,
  "subscription_type": "ip_range" | "asn_sponsoring" | "dns_hosting" | "vps",
  "name": string,
  "description": string | null,
  "amount": number,        // recurring cost in cents/millisats
  "setup_amount": number,  // one-time setup fee in cents/millisats
  "configuration": object | null,
  "resource": object | null
}
```

`subscription_type` is the **LineItemType** discriminant identifying the kind of service this line item bills for. It describes the line item, not the subscription: a subscription has no type of its own, and one subscription can carry line items of different kinds.

`resource` is a typed, tagged reference to the linked resource, **resolved from `subscription_type`** by looking up the back-reference tables (e.g. `vm.subscription_line_item_id`, `ip_range_subscription.subscription_line_item_id`). Use it to resolve the linked resource directly. Current shapes:

- `{ "type": "vps", "vm_id": number }` — links to a VM
- `{ "type": "ip_range", "ip_range_subscription_id": number }` — links to an IP range subscription

`resource` is `null` when the type has no linkable resource (`asn_sponsoring`, `dns_hosting`) or the back-reference row cannot be found.

`configuration` is raw JSON used for **upgrade bookkeeping only** (e.g. `{ "new_cpu": 4, "new_memory": 8589934592, "new_disk": null }`) — it is recorded when a VM's specs are changed and is **not** a resource link. Do not use it to resolve the linked resource; use `resource` instead. It is `null` for line items that have never been upgraded.

#### List Subscription Line Items

```
GET /api/admin/v1/subscriptions/{subscription_id}/line_items
```

Required Permission: `subscription_line_items::view`

Returns all line items for a specific subscription (see [response shape](#subscription-line-item-response-shape)). Note that line items are also included in subscription responses.

#### Get Subscription Line Item

```
GET /api/admin/v1/subscription_line_items/{id}
```

Required Permission: `subscription_line_items::view`

Returns a single line item (see [response shape](#subscription-line-item-response-shape)).

#### Create Subscription Line Item

```
POST /api/admin/v1/subscription_line_items
```

Required Permission: `subscription_line_items::create`

Request body:

```json
{
  "subscription_id": number,
  "subscription_type": "ip_range" | "asn_sponsoring" | "dns_hosting" | "vps",
  "name": string,
  "description": string
  (optional),
  "amount": number,
  // recurring cost in cents/millisats
  "setup_amount": number,
  // one-time setup fee in cents/millisats
  "configuration": object
  (optional)
  // raw upgrade bookkeeping JSON only (e.g. new_cpu/new_memory/new_disk);
  // NOT a resource link. The linked resource is resolved from
  // subscription_type and returned as `resource` in responses.
}
```

Response: Created line item (see [response shape](#subscription-line-item-response-shape)). The `resource` field is resolved from `subscription_type`; `configuration` is echoed back as stored.

#### Update Subscription Line Item

```
PATCH /api/admin/v1/subscription_line_items/{id}
```

Required Permission: `subscription_line_items::update`

Request body (all fields optional):

```json
{
  "subscription_type": "ip_range" | "asn_sponsoring" | "dns_hosting" | "vps",
  "name": string,
  "description": string,
  "amount": number,
  "setup_amount": number,
  "configuration": object
  // raw upgrade bookkeeping JSON only; NOT a resource link
}
```

Response: Updated line item (see [response shape](#subscription-line-item-response-shape)). Changing `subscription_type` changes which resource the `resource` field resolves against.

#### Delete Subscription Line Item

```
DELETE /api/admin/v1/subscription_line_items/{id}
```

Required Permission: `subscription_line_items::delete`

Response:

```json
{
  "data": {
    "deleted": true
  }
}
```

#### List Subscription Payments

```
GET /api/admin/v1/subscriptions/{subscription_id}/payments
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `subscription_payments::view`

Returns paginated list of payments for a specific subscription.

#### Get Subscription Payment

```
GET /api/admin/v1/subscription_payments/{hex_id}
```

Required Permission: `subscription_payments::view`

Returns detailed payment information including company details if available.

#### Complete Subscription Payment

```
POST /api/admin/v1/subscription_payments/{hex_id}/complete
```

Required Permission: `subscription_payments::update`

### Record External On-Chain Payment
```
POST /api/admin/v1/subscription_payments/external
```
Required Permission: `subscription_payments::create`

Body: `{"outpoint": "<txid>:<vout>", "amount_msat": 1100000, "currency": "BTC", "payment_method": "onchain", "subscription_id": 1, "user_id": null, "note": "why"}`

Verifies the outpoint on chain (confirmed, pays our wallet, amount matches). With `subscription_id` inserts a paid, priced renewal keyed by the outpoint and writes a VM history entry with the admin id and note; without it `user_id` is required and the user's account credit is topped up. A repeated outpoint returns 409.

"Pays our wallet" means the output address is one LNVPS issued: it appears on a stored on-chain or FixedFloat payment, an account credit top-up, or a kept `onchain_address_owner` row (purged orders). A deposit to a wallet address that has no such row at all is refused with 400, because `OnChainProvider` cannot list the addresses the wallet owns and the admin API holds no LND connection. Credit those with the account credit adjust endpoint and put the txid in the note. The credit path also writes the admin id, outpoint and note on the `account_credit_event` ledger row.

Manually marks a subscription payment as paid. Sets `is_paid=true`, records `paid_at`, extends the subscription by 30 days, and activates it, then queues the same on-payment handling a Lightning settlement runs (instant app reconcile, applying a VM/app upgrade) on the worker.

Calling it again on an already-paid payment only re-queues that handling (the subscription is not extended twice), so a failed queue dispatch can be retried.

**No request body required.**

Returns the updated `AdminSubscriptionPaymentInfo`.

Errors:
- `500` if the on-payment work could not be queued — retry the call
- `400` if the payment ID format is invalid

### Role Management

#### List Roles

```
GET /api/admin/v1/roles
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `roles::view`

#### Get Role Details

```
GET /api/admin/v1/roles/{id}
```

Required Permission: `roles::view`

#### Create Role

```
POST /api/admin/v1/roles
```

Required Permission: `roles::create`

Body:

```json
{
  "name": "string",
  "description": "string (optional)",
  "permissions": [
    "string"
  ]
}
```

#### Update Role

```
PATCH /api/admin/v1/roles/{id}
```

Required Permission: `roles::update`

Body (all optional):

```json
{
  "name": "string",
  "description": "string",
  "permissions": [
    "string"
  ]
}
```

#### Delete Role

```
DELETE /api/admin/v1/roles/{id}
```

Required Permission: `roles::delete`

### User Role Assignments

#### Get User Roles

```
GET /api/admin/v1/users/{user_id}/roles
```

Required Permission: `users::view`

#### Assign Role to User

```
POST /api/admin/v1/users/{user_id}/roles
```

Required Permission: `roles::update`

Additional restrictions (403 on violation):

- An admin cannot assign a role to themselves.
- Only a `super_admin` may grant the `super_admin` role.
- The granted role's permissions must be a subset of the caller's own permissions (super admins are exempt).

Body:

```json
{
  "role_id": number
}
```

#### Revoke Role from User

```
DELETE /api/admin/v1/users/{user_id}/roles/{role_id}
```

Required Permission: `roles::update`

Additional restrictions (403 on violation):

- Only a `super_admin` may revoke the `super_admin` role.
- A super admin may revoke their own `super_admin` role unless they are the last one holding it.

#### Get Current User's Admin Roles

```
GET /api/admin/v1/me/roles
```

Required Permission: None

### Host Management

#### List Hosts

```
GET /api/admin/v1/hosts
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `hosts::view`

#### Get Host Details

```
GET /api/admin/v1/hosts/{id}
```

Required Permission: `hosts::view`

#### Delete Host

```
DELETE /api/admin/v1/hosts/{id}
```

Required Permission: `hosts::delete`

Refused while the host has active VMs: move or delete those first.

A host that never ran a VM is removed outright along with its disk records. A
host that did keeps its row, flagged `deleted` and forced `enabled: false`,
because its VMs are billing history that still has to resolve the host it ran
on. Deleted hosts disappear from `GET /api/admin/v1/hosts`, region host counts
and region stats, but `GET /api/admin/v1/hosts/{id}` still returns one (with
`"deleted": true`) so views built from historical VMs keep working.

Response:

```json
{
  "success": true,
  "message": "Host deleted successfully"
}
```

#### Update Host Configuration

```
PATCH /api/admin/v1/hosts/{id}
```

Required Permission: `hosts::update`

Body (all optional):

```json
{
  "name": "string",
  "ip": "string",
  "api_token": "string",
  "region_id": number,
  "kind": "libvirt",
  // VmHostKind enum
  "vlan_id": number
  |
  null,
  "mtu": number
  |
  null,
  // MTU setting for network configuration - use null to clear
  "enabled": boolean,
  "cpu_mfg": "string",
  // CPU manufacturer (e.g. "intel", "amd", "apple")
  "cpu_arch": "string",
  // CPU architecture (e.g. "x86_64", "arm64")
  "cpu_features": ["string"],
  // CPU features (e.g. ["AVX2", "AES", "VMX"])
  "load_cpu": number,
  "load_memory": number,
  "load_disk": number,
  "ssh_user": "string",
  // SSH username for host utilities (default: root)
  "ssh_key": "string"
  |
  null
  // SSH private key (PEM format) - use null to clear
}
```

#### Create Host

```
POST /api/admin/v1/hosts
```

Required Permission: `hosts::create`

Body:

```json
{
  "name": "string",
  // Required
  "ip": "string",
  // Required
  "api_token": "string",
  // Required
  "region_id": number,
  // Required
  "kind": "proxmox",
  // Required - VmHostKind enum
  "vlan_id": number
  |
  null,
  "mtu": number,
  // Optional - MTU setting for network configuration
  "cpu": number,
  // Required
  "cpu_mfg": "string",
  // Optional - CPU manufacturer (e.g. "intel", "amd", "apple")
  "cpu_arch": "string",
  // Optional - CPU architecture (e.g. "x86_64", "arm64")
  "cpu_features": ["string"],
  // Optional - CPU features (e.g. ["AVX2", "AES", "VMX"])
  "memory": number,
  // Required
  "enabled": boolean,
  // Optional - default true
  "load_cpu": number,
  // Optional - default 1.0
  "load_memory": number,
  // Optional - default 1.0
  "load_disk": number,
  // Optional - default 1.0
  "ssh_user": "string",
  // Optional - SSH username for host utilities (default: root)
  "ssh_key": "string"
  // Optional - SSH private key (PEM format)
}
```

#### List Host Disks

```
GET /api/admin/v1/hosts/{id}/disks
```

Required Permission: `hosts::view`

#### Get Host Disk Details

```
GET /api/admin/v1/hosts/{host_id}/disks/{disk_id}
```

Required Permission: `hosts::view`

#### Create Host Disk

```
POST /api/admin/v1/hosts/{host_id}/disks
```

Required Permission: `hosts::update`

Body:

```json
{
  "name": "string",
  // Required - Disk name (e.g., "main-storage")
  "size": number,
  // Required - Size in bytes
  "kind": "ssd",
  // Required - DiskType enum: "hdd" or "ssd"
  "interface": "pcie",
  // Required - DiskInterface enum: "sata", "scsi", or "pcie"
  "enabled": boolean
  // Optional - Default: true
}
```

#### Update Host Disk Configuration

```
PATCH /api/admin/v1/hosts/{host_id}/disks/{disk_id}
```

Required Permission: `hosts::update`

Body (all optional):

```json
{
  "name": "string",
  // Disk name
  "size": number,
  // Size in bytes
  "kind": "ssd",
  // DiskType enum: "hdd" or "ssd"
  "interface": "pcie",
  // DiskInterface enum: "sata", "scsi", or "pcie"
  "enabled": boolean
  // Enable/disable disk
}
```

#### Force Host Resource Sync

```
POST /api/admin/v1/hosts/{id}/patch
```

Required Permission: `hosts::update`

Queues a `PatchHost` job for this host: the worker reads the host's real CPU,
memory and disks from the hypervisor and updates the database (adding disks that
aren't recorded yet). Useful right after creating a host, since the equivalent
bulk sync otherwise only runs at worker startup. No body is required. Dummy
hosts are a no-op.

Response:

```json
{
  "job_id": "string"
}
```

#### List Unmanaged VMs

```
GET /api/admin/v1/hosts/{id}/vms/unmanaged
```

Required Permission: `hosts::view`

Discovers VMs that exist on the host but are **not** tracked in the database
(candidates for import). The admin service has no direct connection to the host,
so it dispatches a discovery job to the worker and waits for the reply over a
temporary Redis pub/sub channel; this endpoint therefore requires a running
worker and Redis (returns an error otherwise) and may take up to ~30s. Currently
supported on Proxmox hosts only. VMs outside the managed id range (Proxmox
`vmid < 100`) are omitted since they can't be imported.

Returns an array:

```json
[
  {
    "host_vm_id": number,
    // Raw host VM id (e.g. Proxmox vmid)
    "mapped_vm_id": number | null,
    // Database id this VM would map to on import (vmid - 100)
    "name": "string" | null,
    "cpu": number,
    // Allocated CPU cores
    "memory": number,
    // Allocated memory in bytes
    "disk_size": number,
    // Primary disk size in bytes
    "disk_storage": "string" | null,
    // Storage pool backing the primary disk
    "mac_address": "string" | null,
    "running": boolean
  }
]
```

#### Import VM

```
POST /api/admin/v1/hosts/{id}/vms/import
```

Required Permission: `virtual_machines::create`

Imports an existing host VM into the database, assigning it to a user. Billing
always uses the region's **custom pricing** (required) — if the region has no
enabled custom pricing the import fails. The VM's current specs (CPU/memory/disk,
read live from the host) are captured into a custom template. The database VM id
is fixed by the host id mapping (Proxmox `vmid = db_id + 100`) so all subsequent
lifecycle operations target the correct host VM. No changes are made on the host.
Currently supported on Proxmox hosts only.

The work is performed asynchronously by the worker; the response returns a
`job_id` whose progress can be followed on the job feedback WebSocket.

Body:

```json
{
  "host_vm_id": number,
  // Required - Raw host VM id (e.g. Proxmox vmid)
  "user_id": number,
  // Required - User the imported VM is assigned to
  "reason": "string"
  // Optional - Recorded in VM history metadata
}
```

Response:

```json
{
  "job_id": "string"
}
```

### Region Management

#### List Regions

```
GET /api/admin/v1/regions
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `hosts::view`

Returns paginated list of VM host regions with configuration details, host counts, and statistics (only active VMs are
counted). Each region carries `country_code` (ISO 3166-1 alpha-2, or `null` if not set).

Each region also carries counts of what else is configured there, so an operator
can see what a region holds before touching it:

| Field | Counts |
|---|---|
| `ip_ranges` | IP ranges in the region, enabled or not |
| `vm_templates` | VM templates sold in the region, enabled or not |
| `app_clusters` | App clusters in the region |
| `app_deployments` | Live deployments on those clusters (soft-deleted ones are excluded) |
| `tunnel_pools` | Tunnel pools terminating in the region |
| `vpn_services` | VPN services sold there, counted once each however many interfaces they terminate on |
| `routers` | Routers serving the region |

`routers` is derived rather than stored: a router has no region column, so it is
counted through the tunnel pools that terminate in the region and the access
policies its IP ranges use, de-duplicated so a router reached both ways counts
once.

#### Get Region Details

```
GET /api/admin/v1/regions/{id}
```

Required Permission: `hosts::view`

Returns detailed information about a specific region including host count and statistics (only active VMs are counted).

#### Create Region

```
POST /api/admin/v1/regions
```

Required Permission: `hosts::create`

Body:

```json
{
  "name": "string",
  "company_id": "number | null",
  "country_code": "string | null"
}
```

`country_code` is an ISO 3166-1 alpha-2 code (e.g. `"NL"`), case-insensitive and stored upper-case. Anything other than two letters is rejected.

#### Update Region Configuration

```
PATCH /api/admin/v1/regions/{id}
```

Required Permission: `hosts::update`

Body parameters (all optional):

```json
{
  "name": "string",
  "enabled": boolean,
  "company_id": "number | null",
  "country_code": "string | null"
}
```

Send `country_code` as an empty string to clear it.

#### Delete Region

```
DELETE /api/admin/v1/regions/{id}
```

Required Permission: `hosts::delete`

Note: Regions with assigned hosts cannot be deleted and will be disabled instead to preserve referential integrity.

### VM OS Image Management

#### List VM OS Images

```
GET /api/admin/v1/vm_os_images
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `vm_os_image::view`

Returns paginated list of VM OS images with distribution, version, and configuration details.

#### Get VM OS Image Details

```
GET /api/admin/v1/vm_os_images/{id}
```

Required Permission: `vm_os_image::view`

Returns detailed information about a specific VM OS image.

#### Create VM OS Image

```
POST /api/admin/v1/vm_os_images
```

Required Permission: `vm_os_image::create`

Body:

```json
{
  "distribution": "ubuntu",
  // ApiOsDistribution enum: "ubuntu", "debian", "centos", "fedora", "freebsd", "opensuse", "archlinux", "redhatenterprise", "almalinux", "rockylinux", "alpine", "nixos", "openbsd", "netbsd", "gentoo", "voidlinux"
  "flavour": "string",
  // e.g., "server", "desktop"
  "version": "string",
  // e.g., "22.04", "11", "8"
  "enabled": boolean,
  "release_date": "string (ISO 8601)",
  "url": "string",
  // URL to the cloud image
   "cpu_arch": "string (optional)",
   // CPU architecture (e.g. "x86_64", "arm64"). Defaults to "x86_64" when omitted.
   "default_username": "string (optional)",
   // Default SSH username
   "sha2": "string (optional)",
   // SHA-2 checksum (SHA-256, SHA-384, or SHA-512) for image verification
   "sha2_url": "string (optional)",
   // URL to the SHA-2 checksums file (e.g., https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS)
   "encrypted": boolean (optional, default false)
   // The image encrypts its root disk and prompts for a passphrase on the serial console
}
```

#### Update VM OS Image

```
PATCH /api/admin/v1/vm_os_images/{id}
```

Required Permission: `vm_os_image::update`

Body (all optional):

```json
{
  "distribution": "debian",
  // ApiOsDistribution enum: "ubuntu", "debian", "centos", "fedora", "freebsd", "opensuse", "archlinux", "redhatenterprise", "almalinux", "rockylinux", "alpine", "nixos", "openbsd", "netbsd", "gentoo", "voidlinux"
  "flavour": "string",
  "version": "string",
  "enabled": boolean,
  "release_date": "string (ISO 8601)",
  "url": "string",
   "cpu_arch": "string | null",
   // CPU architecture (e.g. "x86_64", "arm64"); send null to reset to unspecified
   "default_username": "string",
   "sha2": "string (optional)",
   // SHA-2 checksum (SHA-256, SHA-384, or SHA-512) for image verification
   "sha2_url": "string (optional)",
   // URL to the SHA-2 checksums file (e.g., https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS)
   "encrypted": boolean
}
```

#### Trigger Image Download

```
POST /api/admin/v1/vm_os_images/{id}/download
```

Required Permission: `vm_os_image::update`

Enqueues a `DownloadOsImages` work job for the specified image. The worker will download the image to all configured hosts, verifying the checksum against `sha2_url` (or `sha2`) and re-downloading if the file is stale or missing.

Returns:

```json
"Download job enqueued"
```

#### Delete VM OS Image

```
DELETE /api/admin/v1/vm_os_images/{id}
```

Required Permission: `vm_os_image::delete`

Note: VM OS images that are referenced by existing VMs cannot be deleted.

### VM Template Management

#### List VM Templates

```
GET /api/admin/v1/vm_templates
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `vm_template::view`

Returns paginated list of VM templates with configuration details, cost plan names, and region names.

#### Get VM Template Details

```
GET /api/admin/v1/vm_templates/{id}
```

Required Permission: `vm_template::view`

Returns detailed information about a specific VM template including cost plan and region information.

#### Create VM Template

```
POST /api/admin/v1/vm_templates
```

Required Permission: `vm_template::create`

Body:

```json
{
  "name": "string",
  "enabled": boolean,
  // optional, default true
  "expires": "string (ISO 8601) | null",
  // optional
  "cpu": number,
  // CPU cores
  "cpu_mfg": "string",
  // optional - CpuMfg enum, default "unknown" (matches any host)
  "cpu_arch": "string",
  // optional - CpuArch enum, default "unknown" (matches any host)
  "cpu_features": ["string"],
  // optional - array of CpuFeature enum values, default [] (matches any host)
  "memory": number,
  // Memory in bytes
  "disk_size": number,
  // Disk size in bytes
  "disk_type": "hdd",
  // DiskType enum: "hdd" or "ssd"
  "disk_interface": "sata",
  // DiskInterface enum: "sata", "scsi", or "pcie"
  "cost_plan_id": number,
  // optional - if not provided, cost plan will be auto-created
  "region_id": number,
  "ip4_count": number,
  // optional - IPv4 addresses included in this offer, default 1
  "ip6_count": number,
  // optional - IPv6 addresses included in this offer, default 1. Assignment is
  // best-effort: a region with no IPv6 range still provisions

  // Cost plan auto-creation fields (used when cost_plan_id not provided)
  "cost_plan_name": "string",
  // optional, defaults to "{template_name} Cost Plan"
  "cost_plan_amount": number,
  // required if cost_plan_id not provided, in smallest currency units (cents/millisats)
  "cost_plan_currency": "string",
  // optional, defaults to "USD"
  "cost_plan_interval_amount": number,
  // optional, defaults to 1
  "cost_plan_interval_type": "day"
  |
  "month"
  |
  "year",
  // optional, defaults to "month"
  "disk_iops_read": number,
  // optional - max disk read IOPS (default uncapped)
  "disk_iops_write": number,
  // optional - max disk write IOPS (default uncapped)
  "disk_mbps_read": number,
  // optional - max disk read throughput in MB/s (default uncapped)
  "disk_mbps_write": number,
  // optional - max disk write throughput in MB/s (default uncapped)
  "network_mbps": number,
  // optional - max network bandwidth in Mbit/s (default uncapped)
  "cpu_limit": number,
  // optional - max CPU usage as fraction of allocated cores, e.g. 0.5 (default uncapped)
  "transfer_gb": number
  // optional - monthly OUTBOUND transfer allowance in GB (default unmetered).
  // Resets on the 1st of each UTC month; inbound is never counted. Exceeding it
  // does not throttle, suspend or bill — it only drives usage display.
}
```

#### Update VM Template

```
PATCH /api/admin/v1/vm_templates/{id}
```

Required Permission: `vm_template::update`

Body (all optional):

```json
{
  "name": "string",
  "enabled": boolean,
  "expires": "string (ISO 8601) | null",
  "cpu": number,
  "cpu_mfg": "string | null",
  // CpuMfg enum - set null to clear (reset to unknown)
  "cpu_arch": "string | null",
  // CpuArch enum - set null to clear (reset to unknown)
  "cpu_features": ["string"] | null,
  // array of CpuFeature enum values - set null to clear
  "memory": number,
  "disk_size": number,
  "disk_type": "string",
  "disk_interface": "string",
  "cost_plan_id": number,
  "region_id": number,
  "ip4_count": number,
  "ip6_count": number,
  "cost_plan_name": "string",
  // Update associated cost plan name
  "cost_plan_amount": number,
  // Update associated cost plan amount in smallest currency units (cents/millisats)
  "cost_plan_currency": "string",
  // Update associated cost plan currency
  "cost_plan_interval_amount": number,
  // Update associated cost plan interval amount
  "cost_plan_interval_type": "day"
  |
  "month"
  |
  "year",
  // Update associated cost plan interval type
  "disk_iops_read": number | null,
  // Max disk read IOPS — set null to remove limit
  "disk_iops_write": number | null,
  // Max disk write IOPS — set null to remove limit
  "disk_mbps_read": number | null,
  // Max disk read throughput in MB/s — set null to remove limit
  "disk_mbps_write": number | null,
  // Max disk write throughput in MB/s — set null to remove limit
  "network_mbps": number | null,
  // Max network bandwidth in Mbit/s — set null to remove limit
  "cpu_limit": number | null,
  // Max CPU usage as fraction of allocated cores — set null to remove limit
  "transfer_gb": number | null
  // Monthly outbound transfer allowance in GB — set null for unmetered
}
```

#### Delete VM Template

```
DELETE /api/admin/v1/vm_templates/{id}
```

Required Permission: `vm_template::delete`

Note: VM templates that are referenced by existing VMs cannot be deleted. When a template is deleted, its associated
cost plan will also be deleted if no other templates are using it.

### Cost Plan Management

Cost plans define the billing structure for VM templates. When creating VM templates, you can either specify an existing
cost plan or let the system automatically create a new one.

#### List Cost Plans

```
GET /api/admin/v1/cost_plans
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `vm_template::view`

Returns paginated list of cost plans with template usage counts.

#### Get Cost Plan Details

```
GET /api/admin/v1/cost_plans/{id}
```

Required Permission: `vm_template::view`

Returns detailed information about a specific cost plan including the number of templates using it.

#### Create Cost Plan

```
POST /api/admin/v1/cost_plans
```

Required Permission: `vm_template::create`

Body:

```json
{
  "name": "string",
  "amount": number,
  // Cost amount in smallest currency units (cents for fiat, millisats for BTC)
  "currency": "string",
  // Currency code (e.g., "USD", "EUR", "BTC")
  "interval_amount": number,
  // Billing interval count (must be > 0)
  "interval_type": "day"
  |
  "month"
  |
  "year"
  // Billing interval type
}
```

#### Update Cost Plan

```
PATCH /api/admin/v1/cost_plans/{id}
```

Required Permission: `vm_template::update`

Body (all optional):

```json
{
  "name": "string",
  "amount": number,
  // Cost amount in smallest currency units (cents for fiat, millisats for BTC)
  "currency": "string",
  "interval_amount": number,
  "interval_type": "day"
  |
  "month"
  |
  "year"
}
```

#### Delete Cost Plan

```
DELETE /api/admin/v1/cost_plans/{id}
```

Required Permission: `vm_template::delete`

Note: Cost plans that are referenced by existing VM templates cannot be deleted.

### Custom Pricing Models Management

#### List Custom Pricing Models

```
GET /api/admin/v1/custom_pricing
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset
- `region_id`: number (optional) - Filter by region ID
- `enabled`: boolean (optional) - Filter by enabled status

Required Permission: `vm_custom_pricing::view`

Returns paginated list of custom pricing models with configuration details, region names, and disk pricing information.

#### Get Custom Pricing Model Details

```
GET /api/admin/v1/custom_pricing/{id}
```

Required Permission: `vm_custom_pricing::view`

Returns detailed information about a specific custom pricing model including associated disk pricing configurations.

#### Create Custom Pricing Model

```
POST /api/admin/v1/custom_pricing
```

Required Permission: `vm_custom_pricing::create`

Body:

```json
{
  "name": "string",
  "enabled": boolean,
  // optional, default true
  "expires": "string (ISO 8601) | null",
  // optional, null for no expiration
  "region_id": number,
  "currency": "string",
  // e.g., "USD", "EUR", "BTC"
  "cpu_mfg": "string",
  // optional - CpuMfg enum, default "unknown" (matches any host)
  "cpu_arch": "string",
  // optional - CpuArch enum, default "unknown" (matches any host)
  "cpu_features": ["string"],
  // optional - array of CpuFeature enum values, default [] (matches any host)
  "cpu_cost": number,
  // Cost per CPU core per month in smallest currency units (cents/millisats)
  "memory_cost": number,
  // Cost per GB RAM per month in smallest currency units (cents/millisats)
  "ip4_cost": number,
  // Cost per IPv4 address per month in smallest currency units (cents/millisats)
  "ip6_cost": number,
  // Cost per IPv6 address per month in smallest currency units (cents/millisats)
  "min_cpu": number,
  // Minimum CPU cores allowed
  "max_cpu": number,
  // Maximum CPU cores allowed
  "min_memory": number,
  // Minimum memory in bytes
  "max_memory": number,
  // Maximum memory in bytes
  "min_ip4": number,
  // optional - Minimum IPv4 addresses selectable, default 1
  "max_ip4": number,
  // optional - Maximum IPv4 addresses selectable, default 1
  "min_ip6": number,
  // optional - Minimum IPv6 addresses selectable, default 1
  "max_ip6": number,
  // optional - Maximum IPv6 addresses selectable, default 1
  "disk_iops_read": number,
  // optional - Maximum disk read IOPS (omit or null = uncapped)
  "disk_iops_write": number,
  // optional - Maximum disk write IOPS (omit or null = uncapped)
  "disk_mbps_read": number,
  // optional - Maximum disk read throughput in MB/s (omit or null = uncapped)
  "disk_mbps_write": number,
  // optional - Maximum disk write throughput in MB/s (omit or null = uncapped)
  "network_mbps": number,
  // optional - Maximum network bandwidth in Mbit/s (omit or null = uncapped)
  "cpu_limit": number,
  // optional - Maximum CPU usage as a fraction of allocated cores e.g. 0.5 = 50% (omit or null = uncapped)
  "transfer_gb": number,
  // optional - Monthly outbound transfer allowance in GB granted to VMs built on
  // this plan (omit or null = unmetered)
  "min_transfer_gb": number,
  // optional - Smallest monthly transfer a customer may choose, default transfer_gb
  "max_transfer_gb": number,
  // optional - Largest monthly transfer a customer may choose, default transfer_gb
  "transfer_cost_per_tb": number,
  // optional - Cost per TB (1000 GB) of monthly transfer, billed on the whole
  // amount chosen, smallest currency units, default 0
  "min_network_mbps": number,
  // optional - Slowest network speed a customer may choose, default network_mbps
  "max_network_mbps": number,
  // optional - Fastest network speed a customer may choose, default network_mbps
  "network_cost_per_gbps": number,
  // optional - Cost per Gbit/s of network speed, billed on the whole speed chosen,
  // smallest currency units, default 0
  "interval_amount": number,
  // optional - Billing interval, default 1 month. Every rate above is the price for one interval
  "interval_type": "hour" | "day" | "month" | "year",
  "rate_scale": number,
  // optional - Rates (and disk costs) are in 1/rate_scale of the smallest currency unit, default 1.
  // Use 10000 for an hourly model so a rate can be a fraction of a cent
  "disk_pricing": [
    // Array of disk pricing configurations
    {
      "kind": "ssd",
      // DiskType enum: "hdd" or "ssd"
      "interface": "pcie",
      // DiskInterface enum: "sata", "scsi", or "pcie"
      "cost": number,
      // Cost per GB per month in smallest currency units (cents/millisats)
      "min_disk_size": number,
      // Minimum disk size in bytes for this type/interface
      "max_disk_size": number
      // Maximum disk size in bytes for this type/interface
    }
  ]
}
```

#### Update Custom Pricing Model

```
PATCH /api/admin/v1/custom_pricing/{id}
```

Required Permission: `vm_custom_pricing::update`

Body (all optional):

```json
{
  "name": "string",
  "enabled": boolean,
  "expires": "string (ISO 8601) | null",
  "region_id": number,
  "currency": "string",
  "cpu_mfg": "string",
  // CpuMfg enum - filter hosts by CPU manufacturer
  "cpu_arch": "string",
  // CpuArch enum - filter hosts by CPU architecture
  "cpu_features": ["string"],
  // array of CpuFeature enum values - filter hosts by required CPU features
  "cpu_cost": number,
  // Cost per CPU core in smallest currency units (cents/millisats)
  "memory_cost": number,
  // Cost per GB RAM in smallest currency units (cents/millisats)
  "ip4_cost": number,
  // Cost per IPv4 address in smallest currency units (cents/millisats)
  "ip6_cost": number,
  // Cost per IPv6 address in smallest currency units (cents/millisats)
  "min_cpu": number,
  // Minimum CPU cores allowed
  "max_cpu": number,
  // Maximum CPU cores allowed
  "min_memory": number,
  // Minimum memory in bytes
  "max_memory": number,
  // Maximum memory in bytes
  "min_ip4": number,
  // optional - Minimum IPv4 addresses selectable, default 1
  "max_ip4": number,
  // optional - Maximum IPv4 addresses selectable, default 1
  "min_ip6": number,
  // optional - Minimum IPv6 addresses selectable, default 1
  "max_ip6": number,
  // optional - Maximum IPv6 addresses selectable, default 1
  "disk_iops_read": "number | null",
  // Maximum disk read IOPS - send null to clear
  "disk_iops_write": "number | null",
  // Maximum disk write IOPS - send null to clear
  "disk_mbps_read": "number | null",
  // Maximum disk read throughput in MB/s - send null to clear
  "disk_mbps_write": "number | null",
  // Maximum disk write throughput in MB/s - send null to clear
  "network_mbps": "number | null",
  // Maximum network bandwidth in Mbit/s - send null to clear
  "cpu_limit": "number | null",
  // Maximum CPU usage as fraction of allocated cores e.g. 0.5 = 50% - send null to clear
  "transfer_gb": "number | null",
  // Monthly outbound transfer allowance in GB - send null for unmetered
  "min_transfer_gb": number,
  "max_transfer_gb": number,
  "transfer_cost_per_tb": number,
  "min_network_mbps": number,
  "max_network_mbps": number,
  "network_cost_per_gbps": number,
  "interval_amount": number,
  "interval_type": "hour" | "day" | "month" | "year",
  // Billing interval; every rate is the price for one interval. Cannot change while VMs use the model
  "rate_scale": number,
  // Rates and disk costs are in 1/rate_scale of the smallest currency unit. Cannot change while VMs use the model
  "disk_pricing": [
    {
      "kind": "ssd",
      // DiskType enum: "hdd", "ssd"
      "interface": "pcie",
      // DiskInterface enum: "sata", "scsi", "pcie"
      "cost": number,
      // Cost per GB in smallest currency units (cents/millisats)
      "min_disk_size": number,
      // Minimum disk size in bytes for this type/interface
      "max_disk_size": number
      // Maximum disk size in bytes for this type/interface
    }
  ]
}
```

Customers choose monthly transfer and network speed within `min_*`/`max_*`
when ordering or upgrading a custom VM, and `transfer_gb`/`network_mbps` is the
value used when they do not. Both create and update return `400` when a minimum
exceeds its maximum or the default falls outside its range. A plan with
`transfer_gb` or `network_mbps` unset sells no transfer or speed, whatever the
range and cost fields hold. An admin edit of a VM's custom template is not held
to these ranges.

#### Delete Custom Pricing Model

```
DELETE /api/admin/v1/custom_pricing/{id}
```

Required Permission: `vm_custom_pricing::delete`

Note: Custom pricing models that are referenced by existing VMs cannot be deleted and will be disabled instead to
preserve billing consistency.

#### Get Custom VM Template

```
GET /api/admin/v1/custom_templates/{id}
```

Required Permission: `vm_custom_pricing::view`

A custom template is a single VM's spec: it is created when a VM is ordered with a custom spec, or when a standard VM is
upgraded. Editing it changes that VM's hardware and its renewal price.

Returns:

```json
{
  "id": number,
  "cpu": number,
  "memory": number,
  // Memory in bytes
  "disk_size": number,
  // Disk size in bytes
  "disk_type": "ssd",
  // DiskType enum: "hdd", "ssd"
  "disk_interface": "pcie",
  // DiskInterface enum: "sata", "scsi", "pcie"
  "pricing_id": number,
  "pricing_name": "string",
  "region_id": number,
  "region_name": "string | null",
  "currency": "string",
  "price": number,
  // Renewal cost of one billing interval in smallest currency units (cents/millisats), rounded up
  // from the model's finer rate_scale. 0 when the current plan cannot price this spec (a
  // grandfathered VM).
  "price_raw": number,
  "rate_scale": number,
  // The same price unrounded, in 1/rate_scale of the smallest unit
  "interval_amount": number,
  "interval_type": "hour" | "day" | "month" | "year",
  // The billing interval `price` is for (the pricing model's)
  "ip4_count": number,
  "ip6_count": number,
  "cpu_mfg": "string (omitted when any)",
  "cpu_arch": "string (omitted when any)",
  "cpu_features": ["string"],
  "disk_iops_read": "number | null",
  "disk_iops_write": "number | null",
  "disk_mbps_read": "number | null",
  "disk_mbps_write": "number | null",
  "network_mbps": "number | null",
  "cpu_limit": "number | null",
  "firewall_rule_limit": "number | null",
  "transfer_gb": "number | null",
  "vm_ids": [number]
  // VMs using this template — normally exactly one. Empty means the template is
  // orphaned and editing it changes nothing that is running.
}
```

#### Update Custom VM Template

```
PATCH /api/admin/v1/custom_templates/{id}
```

Required Permission: `vm_custom_pricing::update`

Body (all optional; only the fields sent are changed):

```json
{
  "cpu": number,
  "memory": number,
  // Memory in bytes
  "disk_size": number,
  // Disk size in bytes
  "disk_type": "string",
  // "hdd" or "ssd"
  "disk_interface": "string",
  // "sata", "scsi" or "pcie"
  "pricing_id": number,
  // Move the VM onto another custom pricing model
  "ip4_count": number,
  "ip6_count": number,
  "cpu_mfg": "string | null",
  // null clears back to "any"
  "cpu_arch": "string | null",
  // null clears back to "any"
  "cpu_features": ["string"],
  // null or [] clears all required features
  "disk_iops_read": "number | null",
  "disk_iops_write": "number | null",
  "disk_mbps_read": "number | null",
  "disk_mbps_write": "number | null",
  "network_mbps": "number | null",
  "cpu_limit": "number | null",
  // null removes the cap
  "firewall_rule_limit": "number | null",
  // Maximum user firewall rules for this VM; null falls back to the global default
  "transfer_gb": "number | null"
  // null makes transfer unmetered
}
```

`cpu`, `memory` and `disk_size` may only increase. Shrinking a virtual disk destroys the filesystem on the removed
blocks, and CPU/memory follow the same rule so a spec change is never a partial downgrade; downgrade requests are
rejected with 400. The resulting spec is validated against the pricing model's min/max limits and must have a disk price
for its type/interface, so an out-of-range spec is a 400 rather than a VM that cannot be quoted.

A successful patch also:

1. Rewrites the subscription line item amount for every VM using the template, so the next renewal bills the new spec
   (per billing interval of the pricing model, monthly unless it says otherwise).
2. Queues host work: a change to `cpu`, `memory` or `disk_size` runs the same upgrade pipeline a paid upgrade uses (stop,
   resize disk, reconfigure, start); a change to disk type/interface or an IO/network/CPU cap queues a reconfigure only;
   a change the API enforces on its own (`pricing_id`, IP counts, `transfer_gb`, `firewall_rule_limit`) queues nothing.

Returns:

```json
{
  "template": { ... },
  // The stored template, same shape as GET
  "renewal_amount": number,
  // New renewal amount of one billing interval written to each VM's line item, in smallest currency units
  "job_ids": ["string"]
  // One job per VM that needed host work; empty when nothing had to be applied
}
```

Note: creating and deleting custom templates is not exposed. Templates are created by the custom-VM order and upgrade
paths, and a template referenced by a VM cannot be deleted without orphaning that VM's billing.

#### Get Region Pricing Models

```
GET /api/admin/v1/regions/{region_id}/custom_pricing
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset
- `enabled`: boolean (optional) - Filter by enabled status

Required Permission: `vm_custom_pricing::view`

Returns all custom pricing models available for a specific region.

#### Copy Custom Pricing Model

```
POST /api/admin/v1/custom_pricing/{id}/copy
```

Required Permission: `vm_custom_pricing::create`

Body:

```json
{
  "name": "string",
  // Name for the new pricing model
  "region_id": number,
  // Target region ID (optional, defaults to source region)
  "enabled": boolean,
  // Enable the new pricing model (optional, default true)
  "interval_amount": number,
  "interval_type": "hour" | "day" | "month" | "year"
  // Billing interval for the copy (optional, defaults to the source's). A different interval
  // converts every rate so the price over time is unchanged (finer rate_scale when shorter)
}
```

Creates a copy of an existing custom pricing model with all disk pricing configurations.

### Company Management

#### List Companies

```
GET /api/admin/v1/companies
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `company::view`

Returns paginated list of companies with basic information and region count.

#### Get Company Details

```
GET /api/admin/v1/companies/{id}
```

Required Permission: `company::view`

Returns detailed information about a specific company including the number of regions assigned to it.

#### Create Company

```
POST /api/admin/v1/companies
```

Required Permission: `company::create`

Body:

```json
{
  "name": "string",
  // Required - Company name
  "address_1": "string | null",
  // Optional - Primary address line
  "address_2": "string | null",
  // Optional - Secondary address line
  "city": "string | null",
  // Optional - City
  "state": "string | null",
  // Optional - State/province
  "country_code": "string | null",
  // Optional - Country code
  "tax_id": "string | null",
  // Optional - Tax identification number
  "base_currency": "string",
  // Required - Base currency code (EUR, USD, GBP, CAD, CHF, AUD, JPY, BTC)
  "postcode": "string | null",
  // Optional - Postal/ZIP code
  "phone": "string | null",
  // Optional - Phone number
  "email": "string | null",
  // Optional - Contact email
  "referral_rate": 0.0
  // Optional - Default referral commission (whole %, default 0) applied to a
  // referred VM's first payment when the referrer has no per-referrer override
}
```

The `base_currency` field is validated against the supported Currency enum values. Invalid currency codes will be
rejected with an error message listing valid currencies. `referral_rate` must be >= 0.

#### Update Company

```
PATCH /api/admin/v1/companies/{id}
```

Required Permission: `company::update`

Body (all optional):

```json
{
  "name": "string",
  // Company name (cannot be empty if provided)
  "address_1": "string | null",
  // Primary address line
  "address_2": "string | null",
  // Secondary address line
  "city": "string | null",
  // City
  "state": "string | null",
  // State/province
  "country_code": "string | null",
  // Country code
  "tax_id": "string | null",
  // Tax identification number
  "base_currency": "string",
  // Base currency code (EUR, USD, GBP, CAD, CHF, AUD, JPY, BTC)
  "postcode": "string | null",
  // Postal/ZIP code
  "phone": "string | null",
  // Phone number
  "email": "string | null",
  // Contact email
  "referral_rate": 0.0
  // Default referral commission (whole %); must be >= 0
}
```

The `base_currency` field is validated against the supported Currency enum values. `referral_rate` (when provided) must be >= 0.

GET/list company responses include `referral_rate` (the company's default referral commission %).

Note: Empty strings are treated as null values (clearing the field).

#### Delete Company

```
DELETE /api/admin/v1/companies/{id}
```

Required Permission: `company::delete`

Note: Companies with assigned regions cannot be deleted. You must first reassign or remove all regions before deleting a
company.

### IP Range Management

#### List IP Ranges

```
GET /api/admin/v1/ip_ranges
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset
- `region_id`: number (optional) - Filter by region ID

Required Permission: `ip_range::view`

Returns paginated list of IP ranges with region names, access policy names, and assignment counts.

Each IP range also includes a `routers` array — the routers that route the range, resolved via the range's access
policy. Each entry is `{ "id": number, "name": string }`. The array is empty when the range has no access policy or
the policy has no router configured.

#### Get IP Range Details

```
GET /api/admin/v1/ip_ranges/{id}
```

Required Permission: `ip_range::view`

Returns detailed information about a specific IP range including region name, access policy name, and number of active
IP assignments.

#### Create IP Range

```
POST /api/admin/v1/ip_ranges
```

Required Permission: `ip_range::create`

Body:

```json
{
  "cidr": "string",
  // Required - CIDR notation (e.g., "192.168.1.0/24")
  "gateway": "string",
  // Required - Gateway IP address
  "enabled": boolean,
  // Optional - Default: true
  "region_id": number,
  // Required - Region ID
  "reverse_zone_id": "string | null",
  // Optional - Reverse DNS zone ID (provider specific, e.g. Cloudflare reverse zone id)
  "access_policy_id": "number | null",
  // Optional - Access policy ID
  "allocation_mode": "sequential",
  // IpRangeAllocationMode enum: "random", "sequential", or "slaac_eui64", default: "sequential"
  "use_full_range": boolean,
  // Optional - Use first and last IPs in range, default: false
  "forward_dns_server_id": "number | null",
  // Optional - dns_server id used for forward (A/AAAA) records
  "reverse_dns_server_id": "number | null",
  // Optional - dns_server id used for reverse (PTR) records
  "forward_zone_id": "string | null"
  // Optional - Forward DNS zone id (provider specific, e.g. Cloudflare forward zone id)
}
```

#### Update IP Range

```
PATCH /api/admin/v1/ip_ranges/{id}
```

Required Permission: `ip_range::update`

Body (all optional):

```json
{
  "cidr": "string",
  // CIDR notation (e.g., "192.168.1.0/24")
  "gateway": "string",
  // Gateway IP address
  "enabled": boolean,
  // Enable/disable range
  "region_id": number,
  // Region ID
  "reverse_zone_id": "string | null",
  // Reverse DNS zone ID (null to clear)
  "access_policy_id": "number | null",
  // Access policy ID (null to clear)
  "allocation_mode": "sequential",
  // IpRangeAllocationMode enum: "random", "sequential", or "slaac_eui64"
  "use_full_range": boolean,
  // Use first and last IPs in range
  "forward_dns_server_id": "number | null",
  // dns_server id for forward (A/AAAA) records (null to clear)
  "reverse_dns_server_id": "number | null",
  // dns_server id for reverse (PTR) records (null to clear)
  "forward_zone_id": "string | null"
  // Forward DNS zone id (null to clear)
}
```

#### Delete IP Range

```
DELETE /api/admin/v1/ip_ranges/{id}
```

Required Permission: `ip_range::delete`

Note: IP ranges with active IP assignments cannot be deleted. You must first remove all IP assignments before deleting
an IP range.

#### List Free IPs in Range

```
GET /api/admin/v1/ip_ranges/{id}/free_ips
```

Required Permission: `ip_range::view`

Returns a list of all unassigned (free) IP addresses in the specified IPv4 range.

**Limitations:**
- Only available for IPv4 ranges. IPv6 ranges are too large to enumerate and will return an error.
- Reserved IPs (gateway, network address, broadcast address) are excluded from the list.

Response:

```json
{
  "data": [
    "192.168.1.2",
    "192.168.1.3",
    "192.168.1.5",
    "..."
  ]
}
```

#### Patch DNS for Range

```
POST /api/admin/v1/ip_ranges/{id}/patch_dns
```

Required Permission: `ip_range::update`

Queues a background job (`PatchIpRangeDns`) that re-applies forward + reverse DNS records for every
(non-deleted) IP assignment in the range, reconciling them to the range's current DNS server
configuration. Useful after changing a range's `forward_dns_server_id` / `reverse_dns_server_id`
(e.g. switching reverse DNS to OVH). Per-assignment DNS failures are logged and skipped so one bad
record can't abort the batch. Returns a `JobResponse` (`{ "job_id": string }`).

### IP Orders (On-Demand IP Purchases)

Buys IP addresses from an upstream provider (first implementation: OVH additional IPs) and registers
them as `ip_range` rows. This spends real money, so every step is gated:

- the provider must exist (see IP Providers below) and be `enabled`
- by default (`approval-required: true`) an admin must approve each order before anything is bought
- the sum of cost for orders placed this calendar month (UTC) plus the new quote must stay within
  `monthly-spend-cap`, in the provider `currency`
- a request is idempotent: the same `idempotency_key`, or an identical request still in flight,
  returns the existing order instead of creating a second one

Order states: `awaiting_approval`, `approved`, `ordering`, `ordered`, `delivered`, `failed`, `rejected`.
`ordering` means the checkout call was made and its outcome is not yet recorded. A checkout that
errors leaves the order `failed` with a note to verify with the provider; it is never retried
automatically, because the purchase may have happened.

Permissions use the `ip_order` resource: `view` (lists), `create` (order), `update` (approve, reject),
`delete` (release).

Every state change is written to an audit trail and admins are notified on order placed, delivered,
failed, awaiting approval and released.

Providers are database rows, managed through the endpoints below; the worker reads them on every
tick (every 5 minutes), so changes need no restart.

A VM purchase in a region with no free IP is refused up front, at quote and order time, with an
"out of capacity" error, unless the region has an enabled provider rule with `when_no_ip:
"order_and_wait"` (see On-Demand IP Ordering below). Independently of that, `auto_threshold` on a
region rule buys capacity ahead of demand. When an order is in flight or awaiting approval, the
error a buyer sees says so.

#### IP Providers

```
GET    /api/admin/v1/ip_providers
POST   /api/admin/v1/ip_providers
GET    /api/admin/v1/ip_providers/{id}
PATCH  /api/admin/v1/ip_providers/{id}
DELETE /api/admin/v1/ip_providers/{id}
```

Permissions: `ip_order::view`, `create`, `update`, `delete`. Delete is refused (409) while orders
reference the provider.

```json
{
  "name": "ovh",
  "kind": "ovh",
  "enabled": false,
  "url": "https://eu.api.ovh.com",
  "token": "app_key:app_secret:consumer_key",
  "subsidiary": "IE",
  "rir": "ripe",
  "gateway": "203.0.113.254",
  "access_policy_id": 1,
  "approval_required": true,
  "monthly_spend_cap": 5000,
  "currency": "EUR",
  "enable_ranges_on_delivery": true
}
```

`token` is write-only and stored encrypted; responses carry `has_token` instead. `enabled` defaults
to false and `approval_required` to true. `monthly_spend_cap` is in the smallest unit of `currency`
(a fiat currency). `rir` is `ripe` or `arin`. `PATCH` takes any subset; `access_policy_id: null`
clears it.

#### IP Provider Region Rules

```
GET    /api/admin/v1/ip_providers/{id}/regions
POST   /api/admin/v1/ip_providers/{id}/regions
GET    /api/admin/v1/ip_providers/{id}/regions/{rule_id}
PATCH  /api/admin/v1/ip_providers/{id}/regions/{rule_id}
DELETE /api/admin/v1/ip_providers/{id}/regions/{rule_id}
```

```json
{
  "region_id": 1,
  "country": "IE",
  "destination": "ns1234.ip-1-2-3.eu",
  "prefix_len": 32,
  "quantity": 2,
  "auto_threshold": 10,
  "enabled": true,
  "when_no_ip": "order_and_wait",
  "sell_without_capacity": false,
  "wait_refund_hours": 72
}
```

One rule per provider and region. `prefix_len` is 32 or 24 to 30 (blocks need `quantity` 1).
`auto_threshold` orders `quantity` when the region has fewer free addresses (null disables top-up);
at most one automatic order per provider and region per day.

`when_no_ip` is `reject` (default) or `order_and_wait`. `sell_without_capacity` and
`wait_refund_hours` only matter for `order_and_wait`; see below. Setting `order_and_wait` needs the
provider to have a `gateway`.

#### On-Demand IP Ordering

A region sells VMs without pre-loaded IPs when it has an enabled provider with an enabled rule whose
`when_no_ip` is `order_and_wait`. Example for a GB region (id 4) with OVH:

```
POST /api/admin/v1/ip_providers
{ "name": "ovh-gb", "kind": "ovh", "url": "https://eu.api.ovh.com",
  "token": "app_key:app_secret:consumer_key", "subsidiary": "GB", "rir": "ripe",
  "gateway": "203.0.113.254", "approval_required": false,
  "monthly_spend_cap": 5000, "currency": "EUR", "enabled": true }

POST /api/admin/v1/ip_providers/{id}/regions
{ "region_id": 4, "country": "UK", "prefix_len": 32, "quantity": 4,
  "when_no_ip": "order_and_wait", "sell_without_capacity": false, "wait_refund_hours": 72 }
```

With free addresses, a purchase is unchanged. With none:

- **Sale gate (quote and order time, before payment).** The purchase is accepted only if capacity is
  covered: free addresses plus addresses on order cover every VM already waiting plus this one. Else,
  with `sell_without_capacity: true` it is accepted anyway (the customer is told delivery may take
  longer). Otherwise it is refused with "out of capacity" when the provider needs approval, an order
  awaits approval, or the monthly spend cap cannot cover another order.
- **Waiting.** After payment the VM is not spawned. It is recorded as waiting (`status.state`
  `waitingforip` with a `status_reason` in the customer VM API), the admin and customer are
  notified, and an order is created immediately: quantity is the larger of the rule `quantity` and
  every waiting VM's need, minus free and on-order addresses. Ten concurrent purchases make one
  order; a VM that arrives while that order still awaits approval grows it. A recent failed or
  rejected order is not retried automatically.
- **Delivery.** When the order is delivered and the range registered, waiting VMs are released
  oldest first and spawned, and each customer is notified.
- **Failure.** The admin is notified and the VMs stay waiting. When `wait_refund_hours` is greater
  than zero and no order is in flight, a VM that has waited that long is deleted and its payment
  returned to account credit through the owner-deletion refund path.

Approval and the spend cap apply exactly as for any order.

```
GET /api/admin/v1/vm_ip_waits?region_id=4
```

Required Permission: `ip_order::view`. Waiting VMs, oldest first, with `vm_id`, `user_id`,
`region_id`, `ip4_needed`, `released`, `waiting_since`, `ip_order_id`, `ip_order_state` and
`ip_order_error`.

#### Create IP Order

```
POST /api/admin/v1/ip_orders
```

Required Permission: `ip_order::create`

```json
{
  "provider": "ovh",
  "region_id": 1,
  "country": "IE",
  "destination": "ns1234.ip-1-2-3.eu",
  "prefix_len": 32,
  "quantity": 2,
  "idempotency_key": "optional-client-key"
}
```

- `provider`: the `name` of an IP provider
- `prefix_len`: `32` (single addresses, `quantity` of them) or `24` to `30` (one block, `quantity` must be 1). Default 32
- `country`, `destination`: passed to the provider (OVH `country` and `destination` cart configuration)

Returns an `AdminIpOrder`. Queues the `ProcessIpOrder` job, which quotes the order and either waits
for approval or, with approval disabled, places it.

#### List IP Orders

```
GET /api/admin/v1/ip_orders?state=awaiting_approval&region_id=1&limit=50&offset=0
```

Required Permission: `ip_order::view`. Paginated list of `AdminIpOrder`, newest first.

#### Get IP Order

```
GET /api/admin/v1/ip_orders/{id}
```

Required Permission: `ip_order::view`. `AdminIpOrder` plus `ranges` (registered ranges with provider
and cost) and `audit` (`id`, `event`, `detail`, `actor_user_id`, `created`).

#### Approve / Reject IP Order

```
POST /api/admin/v1/ip_orders/{id}/approve
POST /api/admin/v1/ip_orders/{id}/reject
```

Required Permission: `ip_order::update`. Only `awaiting_approval` orders can be decided (otherwise 409).
Approving queues `ProcessIpOrder`, which spends the money.

#### List Bought Ranges

```
GET /api/admin/v1/ip_order_ranges
```

Required Permission: `ip_order::view`. Paginated `AdminIpOrderRange` (`cidr`, `ip_range_id`,
`provider`, `cost`, `currency`, `released_at`).

#### Release Range

```
POST /api/admin/v1/ip_ranges/{id}/release
```

Required Permission: `ip_order::delete`. Terminates a bought range with its provider and disables the
`ip_range`. Refused with 409 while the range has any allocated IP, and re-checked by the job. Returns
a `JobResponse`.

#### AdminIpOrder

```json
{
  "id": 1,
  "provider": "ovh",
  "region_id": 1,
  "idempotency_key": null,
  "country": "IE",
  "destination": null,
  "prefix_len": 32,
  "quantity": 2,
  "state": "ordered",
  "provider_order_id": "424242",
  "cost": 478,
  "currency": "EUR",
  "auto": false,
  "requested_by": 1,
  "approved_by": 1,
  "approved_at": "2026-11-04T12:00:00Z",
  "error": null,
  "created": "2026-11-04T11:59:00Z",
  "ordered_at": "2026-11-04T12:00:05Z",
  "delivered_at": null
}
```

`cost` is in the currency's smallest unit (cents), including tax as quoted by the provider.

### Access Policy Management

#### List Access Policies

```
GET /api/admin/v1/access_policies
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `access_policy::view`

Returns paginated list of access policies with router names and IP range usage counts.

#### Get Access Policy Details

```
GET /api/admin/v1/access_policies/{id}
```

Required Permission: `access_policy::view`

Returns detailed information about a specific access policy including router name and number of IP ranges using this
policy.

#### Create Access Policy

```
POST /api/admin/v1/access_policies
```

Required Permission: `access_policy::create`

Body:

```json
{
  "name": "string",
  // Required - Policy name
  "kind": "static_arp",
  // NetworkAccessPolicyKind enum: "static_arp", default: "static_arp"
  "router_id": "number | null",
  // Optional - Router ID for policy application
  "interface": "string | null"
  // Optional - Interface name for policy application
}
```

#### Update Access Policy

```
PATCH /api/admin/v1/access_policies/{id}
```

Required Permission: `access_policy::update`

Body (all optional):

```json
{
  "name": "string",
  // Policy name
  "kind": "static_arp",
  // NetworkAccessPolicyKind enum: "static_arp"
  "router_id": "number | null",
  // Router ID (null to clear)
  "interface": "string | null"
  // Interface name (null to clear)
}
```

#### Delete Access Policy

```
DELETE /api/admin/v1/access_policies/{id}
```

Required Permission: `access_policy::delete`

Note: Access policies that are used by IP ranges cannot be deleted. You must first remove the policy from all IP ranges
before deleting it.

### Router Management

#### List Routers

```
GET /api/admin/v1/routers
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `router::view`

Returns paginated list of routers with configuration details and access policy usage counts.

#### Get Router Details

```
GET /api/admin/v1/routers/{router_id}
```

Required Permission: `router::view`

Returns detailed information about a specific router including the number of access policies using this router.

#### Create Router

```
POST /api/admin/v1/routers
```

Required Permission: `router::create`

Body:

```json
{
  "name": "string",
  // Required - Router name
  "enabled": boolean,
  // Optional - Default: true
  "kind": "mikrotik",
  // RouterKind enum: "mikrotik" or "ovh_additional_ip"
  "url": "string",
  // Required - Router API URL
  "token": "string"
  // Required - Authentication token
}
```

#### Update Router

```
PATCH /api/admin/v1/routers/{router_id}
```

Required Permission: `router::update`

Body (all optional):

```json
{
  "name": "string",
  // Router name
  "enabled": boolean,
  // Enable/disable router
  "kind": "mikrotik",
  // RouterKind enum: "mikrotik" or "ovh_additional_ip"
  "url": "string",
  // Router API URL
  "token": "string"
  // Authentication token
}
```

#### Delete Router

```
DELETE /api/admin/v1/routers/{router_id}
```

Required Permission: `router::delete`

Note: Routers that are used by access policies cannot be deleted. You must first remove the router from all access
policies before deleting it.

#### List Router Tunnels

```
GET /api/admin/v1/routers/{router_id}/tunnels
```

Required Permission: `router::view`

Returns the cached tunnel inventory discovered on the router (GRE/VXLAN/WireGuard). Each entry: `id`, `router_id`,
`name`, `kind` (`"gre"` | `"vxlan"` | `"wireguard"`), `local_addr`, `remote_addr`, `enabled`, `last_seen`. Refreshed
by a background sampler (~60s).

Field meanings:

- `enabled` — **administrative** state. `true` = the interface is configured and not shut down. This is independent of
  whether the tunnel is actually passing traffic.
- `local_addr` / `remote_addr` — tunnel endpoints. A value of `"any"` (e.g. the catch-all `gre0`/`gretap0` template
  interfaces) means no specific endpoint is bound; these are usually unused template devices.
- `last_seen` — when the background sampler last observed this interface in the router's inventory (not a traffic
  timestamp).

#### Get Tunnel Traffic History

```
GET /api/admin/v1/routers/{router_id}/tunnels/{tunnel_name}/traffic
```

Required Permission: `router::view`

Query parameters (optional): `from`, `to` (RFC3339 timestamps; default: last 24 hours).

Returns per-tunnel traffic samples: `tunnel_name`, `rx_bytes`, `tx_bytes`, `sampled_at`. Tunnel interface counters
are the canonical per-session traffic source — BGP sessions expose no byte counters.

#### Toggle Tunnel

```
POST /api/admin/v1/routers/{router_id}/tunnels/{tunnel_name}/toggle
```

Required Permission: `router::update`

Enable or disable a tunnel interface.

Body:

```json
{
  "enabled": boolean
}
```

Returns a `JobResponse` (`{ "job_id": "string" }`). The change is applied asynchronously by the worker (Linux
`ip link set <iface> up|down`, RouterOS `disabled` flag) and the tunnel cache is refreshed afterwards. The cached
`enabled` flag reflects the interface's live up/down state.

#### List BGP Sessions

```
GET /api/admin/v1/routers/{router_id}/bgp/sessions
```

Required Permission: `router::view`

Returns cached BGP sessions: `id`, `router_id`, `name`, `peer_ip`, `peer_asn`, `local_asn`, `state`,
`prefixes_received`, `prefixes_sent`, `enabled`, `direction` (`"upstream"` | `"downstream"` | `"peer"` |
`"unknown"`), `last_seen`.

Field meanings (note that `enabled` and `state` are **independent** — `enabled` is admin config, `state` is the live
protocol status):

- `enabled` — **administrative** state. `true` = the session is configured and not administratively shut down
  (the operator wants it up). This is *not* the same as the session being up. Toggled via the endpoint below.
- `state` — **operational** BGP FSM state, reported live by the routing daemon and copied verbatim. It is **not**
  a boolean and does **not** mean "disabled". Standard progression is
  `Idle` → `Connect` → `Active` → `OpenSent` → `OpenConfirm` → `Established`, plus `Down` (BIRD: protocol not started
  or not up). Only `Established` means the session is up and exchanging routes.
  - `"Established"` — session is up; `prefixes_received`/`prefixes_sent` are populated.
  - `"Active"` — the local router is actively trying to reach the peer (TCP not yet established) — typically the
    peer is unreachable or not answering.
  - `"Down"` / `"Idle"` — session is enabled but not up (transport down, neighbor mis-config, AFI not enabled on the
    remote side, ACL/next-hop reachability, etc.).
- `prefixes_received` / `prefixes_sent` — route counts; `null` until the session reaches `Established`.
- `direction` — peer classification relative to us: `"upstream"` (transit provider), `"downstream"` (customer),
  `"peer"` (settlement-free peer), or `"unknown"` (not yet classified — common for sessions that are not
  `Established`).
- `last_seen` — when the background sampler last refreshed this session's cached state.

> **Common confusion:** a session showing `"enabled": true` with `"state": "Down"` is *not* a contradiction — it is
> administratively on but the BGP protocol has not come up. A frequent real-world pattern is an IPv6 session being
> `Established` while the IPv4 session to the same peer is `Down`/`Active`, which points to an IPv4-transport or
> IPv4-AFI problem rather than a disabled session.

#### Toggle BGP Session

```
POST /api/admin/v1/routers/{router_id}/bgp/sessions/toggle
```

Required Permission: `router::update`

Body:

```json
{
  "session_id": "string",
  // Backend session id from the sessions listing (protocol name on BIRD, .id on Mikrotik)
  "enabled": boolean
}
```

Returns a `JobResponse` (`{ "job_id": "string" }`). The enable/disable is applied asynchronously by the worker and
the session cache is refreshed afterwards.

#### List BGP Routes

```
GET /api/admin/v1/routers/{router_id}/bgp/routes
```

Required Permission: `router::view`

Returns the router's cached BGP route table — the prefixes the router originates/announces, plus a detected default
route. Each `AdminRouterBgpRoute`:

- `router_id` — owning router id.
- `prefix` — destination prefix in CIDR notation.
- `next_hop` — next hop / gateway, or `null`.
- `is_default` — `true` when this entry is the router's default route (`0.0.0.0/0` / `::/0`).
- `last_seen` — when the background sampler last refreshed this route's cached state.

Routes are refreshed (~60s) alongside tunnels and BGP sessions by replacing the whole per-router snapshot each cycle,
so prefixes the router no longer originates disappear. Multiple routes to the same prefix (ECMP / differing
next-hops) are preserved — prefix is not a unique key. The originated-route query is scoped to locally-originated
prefixes, so it stays bounded even on routers carrying a full DFZ table.

#### Set Default Route

```
POST /api/admin/v1/routers/{router_id}/routes/default
```

Required Permission: `router::update`

Install or replace the router's **static** default route.

Body:

```json
{
  "next_hop": "string"
  // Next-hop / gateway IP address. The address family of the default route
  // (0.0.0.0/0 vs ::/0) is inferred from this value.
}
```

Returns a `JobResponse` (`{ "job_id": "string" }`). The change is applied asynchronously by the worker and the route
cache is refreshed afterwards. An invalid `next_hop` (not an IP address) is rejected. Only available on routers that
support BGP/routing.

#### Clear Default Route

```
DELETE /api/admin/v1/routers/{router_id}/routes/default
```

Required Permission: `router::update`

Remove the router's static default route(s). Idempotent — succeeds even when no default route is configured. Returns a
`JobResponse`.

### DNS Server Management

DNS providers are configured in the database (`dns_server` table) and referenced per IP range via
`forward_dns_server_id` / `reverse_dns_server_id` (see IP Range Management). This replaces the old static
`dns` block in `config.yaml`.

#### List DNS Servers

```
GET /api/admin/v1/dns_servers
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset

Required Permission: `dns_server::view`

Returns a paginated list of DNS servers. Each entry includes `id`, `name`, `enabled`, `kind`, `url`, and
`ip_range_count` (number of IP ranges referencing it for forward or reverse DNS). The `token` is never returned.

#### Get DNS Server Details

```
GET /api/admin/v1/dns_servers/{dns_server_id}
```

Required Permission: `dns_server::view`

#### List DNS Server Zones

```
GET /api/admin/v1/dns_servers/{dns_server_id}/zones
```

Required Permission: `dns_server::view`

Lists the DNS zones available on the given DNS server, for use when selecting a
forward/reverse zone id on an IP range. Providers without a zone concept return
an empty list (OVH reverse DNS is keyed per-IP block and exposes no zones).

Response:

```json
{
  "data": [
    {
      "id": "string",
      // Provider specific zone id (e.g. Cloudflare zone id)
      "name": "string"
      // Human readable zone name (e.g. example.com)
    }
  ]
}
```

#### Create DNS Server

```
POST /api/admin/v1/dns_servers
```

Required Permission: `dns_server::create`

Body:

```json
{
  "name": "string",
  // Required - Display name
  "enabled": boolean,
  // Optional - Default: true
  "kind": "cloudflare",
  // DnsServerKind enum: "cloudflare" (forward + reverse) or "ovh" (reverse only)
  "url": "string",
  // Optional - API base url (required for OVH, e.g. https://eu.api.ovh.com)
  "token": "string"
  // Required - Credential token. Cloudflare: bearer token.
  //            OVH: "application_key:application_secret:consumer_key"
}
```

#### Update DNS Server

```
PATCH /api/admin/v1/dns_servers/{dns_server_id}
```

Required Permission: `dns_server::update`

Body (all optional): `name`, `enabled`, `kind`, `url`, `token`.

#### Delete DNS Server

```
DELETE /api/admin/v1/dns_servers/{dns_server_id}
```

Required Permission: `dns_server::delete`

Note: DNS servers referenced by any IP range (forward or reverse) cannot be deleted. Remove the reference from all IP
ranges first.

### Abuse Cases

Backs section 6.1 of the Terms. A case is one report about one VM. Actions on it (forwarded, restricted, suspended,
terminated, reinstated, no action) are the decisions. Closed cases are deleted by the worker 12 months after closing, or
6 months after receipt for a Canadian copyright notice (`kind: copyright_ca`) with no proceedings started.

Permission resource is `abuse` (`create`, `view`, `update`, `delete`), granted to `super_admin` by default.

```
POST /api/admin/v1/abuse/cases
GET  /api/admin/v1/abuse/cases?user_id=&vm_id=&open=&limit=&offset=
GET  /api/admin/v1/abuse/cases/{id}
POST /api/admin/v1/abuse/cases/{id}/actions
POST /api/admin/v1/abuse/cases/{id}/close
POST /api/admin/v1/abuse/cases/{id}/challenges
POST /api/admin/v1/abuse/challenges/{id}/decision
```

- **Open a case** (`abuse::create`): `vm_id`, `kind` (`abuse`, `illegal_content`, `copyright_ca`), `reported_ip`,
  `incident_at`, `reporter_email`, `summary`, `proceedings_started`. The customer is taken from the VM and is emailed
  (and messaged on their chosen channels) that a report was received, with the case number and `summary`, so write the
  summary for the customer to read and leave reporter details out of it. A reporter email gets a receipt. Each case
  reports `report_count_for_service`, the number of cases on the same VM, so repeats count.
- **Record an action** (`abuse::update`): `kind`, `reason`, `facts`, `legal_basis`, `followed_report`,
  `notice_withheld`. `suspended` and `terminated` disable the VM and queue a reconfigure; `reinstated` re-enables it.
  Unless `notice_withheld` is set (text saying why the law requires it) or the kind is `no_action`, the customer is
  emailed a statement of reasons: what was done, the facts, the reason, whether a report led to it, the law or Terms
  section, and how to challenge. The email goes out whatever the customer's notification preferences. `notified_at`
  shows when it was delivered. For `illegal_content` cases the reporter is told of the outcome, and for `copyright_ca`
  when the notice is forwarded.
- **Record a challenge** (`abuse::create`): `action_id`, `message`. Refused more than 183 days after the action.
- **Decide a challenge** (`abuse::update`): `outcome` (`upheld`, `reversed`), `response`. `reversed` re-enables a
  disabled VM. The customer is emailed the result.

Customer endpoints: `GET /api/v1/abuse/cases`, `GET /api/v1/abuse/cases/{id}` (decisions with their reasons, with
withheld ones left out, and the date each can be challenged until) and `POST /api/v1/abuse/cases/{id}/challenges`.
The reporter's email and the reported IP are never returned to the customer.

### Sanctions Screening

On-chain deposits and customers are screened against the OFAC SDN list and the EU consolidated financial sanctions
list, refreshed daily by the worker (see `docs/config.md`). A hit holds and flags for review; nothing is rejected
outright. Every match is logged with the list, its version and fetch time, the matched entry and a score.

Permission resource is `sanctions` (`create`, `view`, `update`, `delete`), granted to `super_admin` by default.

```
GET  /api/admin/v1/sanctions/lists
POST /api/admin/v1/sanctions/lists/refresh
GET  /api/admin/v1/sanctions/matches?open=&status=&subject=&user_id=&payment_ref=&limit=&offset=
GET  /api/admin/v1/sanctions/matches/{id}
POST /api/admin/v1/sanctions/matches/{id}/clear
POST /api/admin/v1/sanctions/matches/{id}/confirm
GET  /api/admin/v1/sanctions/screenings?held=&user_id=&payment_id=&limit=&offset=
POST /api/admin/v1/sanctions/users/{id}/screen
```

- **Lists** (`sanctions::view`): the newest stored version of each list: `id`, `source` (`ofac_sdn`, `eu_fsf`),
  `version`, `sha256`, `entry_count`, `fetched`, `checked`. **Refresh** (`sanctions::update`) queues the fetch now and
  is audited as `admin.sanctions.refresh`.
- **Matches** (`sanctions::view`): `id`, `created`, `subject` (`user`, `payment`), `user_id`, `payment_ref` (the deposit
  outpoint `txid:vout`), `field` (`name`, `email`, `entity`, `address`), `subject_value`, `list_source`,
  `list_version`, `list_fetched`, `entry_id`, `entry_name`, `score` (1.0 for an exact or normalised exact match),
  `status` (`review`, `held`, `cleared`, `confirmed`), `resolved_by`, `resolved_at`, `resolution_reason`. `open=true`
  lists `review` and `held`. The single match adds `screening` (the payment screening row for a payment match) and
  `orders_held` (for a user match, whether new orders are still on hold).
  - `held`: an exact name or email match, a listed source address, or the entity rule (a customer with a tax id whose
    country or VAT prefix is Russia or Belarus, `list_source: eu_reg_833_2014_art_5b`). New VM orders for the user, or
    the deposit, are held.
  - `review`: a near name match (score 0.90 to 0.999) or a single-word name. Nothing is held.
- **Clear or confirm** (`sanctions::update`): body `{reason}` (required). Only an open match can be resolved; a second
  call returns 409. Audited as `admin.sanctions.clear` or `admin.sanctions.confirm` with the admin and the reason.
  Clearing the last blocking match on a held deposit queues `ReleaseHeldDeposit`, which credits it exactly once.
  Confirming keeps the hold. Customers with a `confirmed` match stay held for new orders. Existing VMs are never
  touched.
- **Screenings** (`sanctions::view`): one row per settled payment or detected deposit: `payment_ref`, `payment_id`,
  `user_id`, `payment_method`, `mode` (`screened` against the lists, `delegated` to the provider, `unscreened` when the
  sources could not be read or no list was loaded), `provider`, `result` (the hits, or what the provider returned),
  `held`, `source_addresses`, `amount_msat`, `created`, `released_at`. Unscreened deposits are held and rescreened every
  10 minutes.
- **Screen a user now** (`sanctions::update`): returns `{held, review, new_matches}`.

`GET /api/admin/v1/subscription_payments/{id}` includes the payment's `screening` rows when there are any.

When a customer's orders are held, `POST /api/v1/vm` and `POST /api/v1/vm/custom-template` return 403 with
"New orders on this account are on hold pending a compliance review. Please contact support."

### Swap Order Clients

Every FixedFloat swap order records who placed it and from where. Rows are kept for 13 months (395 days) and then deleted by
the worker. They survive deletion of the user until then.

#### List Swap Orders

```
GET /api/admin/v1/swap_orders
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset
- `user_id`: number (optional) - Filter by user
- `order_id`: string (optional) - Filter by FixedFloat order id

Required Permission: `subscription_payments::view`

Each row has `id`, `user_id`, `order_id`, `payment_id` (hex, the subscription payment or credit top-up it paid for),
`coin`, `ip`, `user_agent`, `accept_language` and `created`.

### VM IP Assignment Management

VM IP assignments bind specific IP addresses from IP ranges to virtual machines. These endpoints provide comprehensive
management of these assignments.

#### List VM IP Assignments

```
GET /api/admin/v1/vm_ip_assignments
```

Query Parameters:

- `limit`: number (optional) - Items per page (max 100, default 50)
- `offset`: number (optional) - Pagination offset
- `vm_id`: number (optional) - Filter by VM ID
- `ip_range_id`: number (optional) - Filter by IP range ID
- `ip`: string (optional) - Filter by specific IP address
- `include_deleted`: boolean (optional) - Include soft-deleted assignments (default false)

Required Permission: `ip_range::view`

Returns paginated list of VM IP assignments with enriched data including user IDs, IP range CIDRs, region names, and all
relevant IDs (vm_id, ip_range_id, region_id, user_id) for easy cross-referencing.

**Automatic IP Assignment:** When creating IP assignments without specifying an IP address, the system uses the IP
range's allocation mode:

- **Sequential**: Assigns IPs in order, starting from the beginning of the range
- **Random**: Randomly selects available IPs from the range
- **SLAAC EUI-64**: Uses IPv6 Stateless Address Autoconfiguration with EUI-64 (IPv6 only)

#### Get VM IP Assignment Details

```
GET /api/admin/v1/vm_ip_assignments/{id}
```

Required Permission: `ip_range::view`

Returns detailed information about a specific VM IP assignment including IP range and region details, with all relevant
IDs for easy cross-referencing.

#### Create VM IP Assignment

```
POST /api/admin/v1/vm_ip_assignments
```

Required Permission: `virtual_machines::update`

Body:

```json
{
  "vm_id": number,
  // Required - VM ID to assign IP to
  "ip_range_id": number,
  // Required - IP range ID to assign from
  "ip": "string | null",
  // Optional - Specific IP to assign (if null, auto-assigns from range)
  "arp_ref": "string | null",
  // Optional - External ARP reference ID
  "dns_forward": "string | null",
  // Optional - Forward DNS FQDN
  "dns_reverse": "string | null"
  // Optional - Reverse DNS FQDN
}
```

Note: If `ip` is not provided, the system will automatically assign an available IP from the specified range using the
range's allocation mode (sequential, random, or SLAAC EUI-64). If `ip` is provided, it must be within the specified IP
range's CIDR and not already assigned to another VM.

**Asynchronous Processing:** This endpoint dispatches an `AssignVmIp` work job for distributed processing. The operation
returns immediately with a job ID. Use the job feedback pub/sub channels to monitor progress.

Response:

```json
{
  "data": {
    "job_dispatched": true,
    "job_id": "stream-id-12345"
  }
}
```

#### Update VM IP Assignment

```
PATCH /api/admin/v1/vm_ip_assignments/{id}
```

Required Permission: `virtual_machines::update`

Body (all optional):

```json
{
  "ip": "string",
  // New IP address (must be within the IP range)
  "arp_ref": "string | null",
  // ARP reference ID (null to clear)
  "dns_forward": "string | null",
  // Forward DNS FQDN (null to clear)
  "dns_reverse": "string | null"
  // Reverse DNS FQDN (null to clear)
}
```

**Asynchronous Processing:** This endpoint dispatches an `UpdateVmIp` work job for distributed processing. The operation
returns immediately with a job ID.

Response:

```json
{
  "data": {
    "job_dispatched": true,
    "job_id": "stream-id-12345"
  }
}
```

#### Delete VM IP Assignment

```
DELETE /api/admin/v1/vm_ip_assignments/{id}
```

Required Permission: `virtual_machines::update`

Soft-deletes the VM IP assignment, marking it as deleted rather than permanently removing it from the database.

Response:

```json
{
  "data": {
    "job_id": "stream-id-12345"
  }
}
```

**Asynchronous Processing:** This endpoint dispatches an `UnassignVmIp` work job for distributed processing. The
operation returns immediately with a job ID.

### VM Extra Allowed IPs

Addresses a VM may send from in addition to its own assigned IPs, for a floating address that moves between VMs (a
MetalLB or keepalived VIP). On Proxmox hosts with the firewall on, each entry is added to the VM's `ipfilter-net0`
set with its comment, and the worker's firewall sync (`PatchHosts`, `ApplyVmFirewall`) keeps it there. Entries are
admin only and never shown to the customer. They carry no billing, DNS or ARP.

#### List Extra Allowed IPs

```
GET /api/admin/v1/vms/{id}/extra_allowed_ips
```

Required Permission: `virtual_machines::view`

Response:

```json
{
  "data": [
    {
      "id": 1,
      "vm_id": 2069,
      "ip": "185.18.221.135",
      "comment": "k8s ingress VIP",
      "created": "2026-11-24T15:30:00Z"
    }
  ]
}
```

#### Add Extra Allowed IP

```
POST /api/admin/v1/vms/{id}/extra_allowed_ips
```

Required Permission: `virtual_machines::update`

Body:

```json
{
  "ip": "185.18.221.135",
  "comment": "k8s ingress VIP"
}
```

- `ip`: one literal IPv4 or IPv6 address. `/32` and `/128` are accepted and dropped; any other prefix is refused (400).
  The address is stored in canonical form.
- `comment`: required, one line, at most 200 characters. It is the comment shown on the Proxmox ipset entry.

Refused with 409 when the address is assigned (`vm_ip_assignment`, not deleted) to a VM of a different user, when it
is already on this VM's list, or when the VM is deleted. An address assigned to another VM of the same user is
allowed: that is the floating VIP case. The change is written to the audit log (`admin.vm.extra_ip.add`) and an
`ApplyVmFirewall` job is queued. Returns the new entry.

#### Remove Extra Allowed IP

```
DELETE /api/admin/v1/vms/{id}/extra_allowed_ips/{entry_id}
```

Required Permission: `virtual_machines::update`

Deletes the entry (404 when it does not belong to this VM), writes `admin.vm.extra_ip.remove` to the audit log and
queues `ApplyVmFirewall`, which removes the address from the ipset.

### Work Job Feedback System

Many admin endpoints now dispatch work jobs for asynchronous processing instead of blocking operations. This provides
better performance and scalability for resource-intensive operations.

#### Job Feedback Channels

Work jobs publish real-time feedback via Redis pub/sub channels:

**Specific job feedback:** `worker:feedback:{job_id}` - Monitor a specific job
**Global feedback:** `worker:feedback` - Monitor all job activity

#### Job Feedback Message Format

Job feedback messages use Rust enum serialization where the enum variant becomes the key. Here are the possible status
formats:

**Job Started:**

```json
{
  "job_id": "stream-id-12345",
  "job_type": "StartVm",
  "status": "Started",
  "timestamp": 1640995200,
  "metadata": {}
}
```

**Job Progress:**

```json
{
  "job_id": "stream-id-12345",
  "job_type": "StartVm",
  "status": {
    "Progress": {
      "percent": 50,
      "message": "Configuring network..."
    }
  },
  "timestamp": 1640995200,
  "metadata": {}
}
```

**Job Completed:**

```json
{
  "job_id": "stream-id-12345",
  "job_type": "StartVm",
  "status": {
    "Completed": {
      "result": "VM started successfully"
    }
  },
  "timestamp": 1640995200,
  "metadata": {}
}
```

**Job Failed:**

```json
{
  "job_id": "stream-id-12345",
  "job_type": "StartVm",
  "status": {
    "Failed": {
      "error": "VM failed to start: insufficient resources"
    }
  },
  "timestamp": 1640995200,
  "metadata": {}
}
```

**Job Cancelled:**

```json
{
  "job_id": "stream-id-12345",
  "job_type": "StartVm",
  "status": {
    "Cancelled": {
      "reason": "Admin cancelled operation"
    }
  },
  "timestamp": 1640995200,
  "metadata": {}
}
```

#### Job Status Types

- **Started** - Job has begun execution
- **Progress** - Job progress with percentage (0-100) and optional message
- **Completed** - Job completed successfully with optional result message
- **Failed** - Job failed with detailed error message
- **Cancelled** - Job was cancelled with optional reason

#### Work Job Types

The following admin operations are processed asynchronously via work jobs:

- **CreateVm** - Create a VM for a specific user (admin action)
- **StartVm** - Start a VM via the provisioner
- **StopVm** - Stop a VM via the provisioner
- **DeleteVm** - Delete a VM and clean up resources
- **ProcessVmRefund** - Process automated VM refunds
- **AssignVmIp** - Assign IP address to VM via provisioner
- **UnassignVmIp** - Remove IP assignment from VM via provisioner
- **UpdateVmIp** - Update VM IP assignment configuration
- **ConfigureVm** - Re-configure VM using current database settings
- **BulkMessage** - Send bulk messages to active customers

#### Monitoring Job Progress

To monitor job progress, subscribe to the appropriate Redis pub/sub channel:

```bash
# Monitor all job activity
redis-cli SUBSCRIBE worker:feedback

# Monitor specific job
redis-cli SUBSCRIBE worker:feedback:stream-id-12345
```

**Integration Notes:**

- All job feedback messages are JSON-encoded
- Jobs include unique worker IDs for tracking which worker processed the job
- Failed jobs include detailed error messages for debugging
- Completed jobs may include result data or success confirmations

#### WebSocket Endpoints

For real-time job monitoring via WebSocket connections:

##### Job Feedback WebSocket

```
GET /api/admin/v1/jobs/feedback?ticket={ticket}&job_id={job_id} (WebSocket)
```

Required Permission: `virtual_machines::view`

**Query Parameters:**

- `ticket`: Single-use ticket from `POST /api/admin/v1/auth/ticket` (preferred; WebSocket handshakes cannot carry an `Authorization` header)
- `auth`: Base64-encoded NIP-98 authentication token (**deprecated**, kept for existing clients — prefer `ticket`)
- `job_id`: Specific job ID to monitor (optional, omit for global monitoring)

Exactly one of `ticket` or `auth` must be supplied. A NIP-98 event passed as
`auth` must be signed over this exact path with method `GET`; its signature is
verified (this was previously **not** the case) and, like all NIP-98 auth, it is
single-use and valid for 60 seconds.

##### Issue a WebSocket Ticket

```
POST /api/admin/v1/auth/ticket
```

Required Permission: `virtual_machines::view`

Authenticates normally (via the `Authorization` header) and returns a
short-lived credential for a WebSocket handshake.

**Request Body:**

```json
{
  "path": "/api/admin/v1/jobs/feedback"
}
```

**Response:**

```json
{
  "data": {
    "ticket": "eyJzdWIiOi...",
    "expires_in": 30
  }
}
```

The ticket is valid for one use, for that exact path, for 30 seconds. It is not
a general bearer credential: `path` must be `/api/admin/v1/jobs/feedback`, and
the caller must already hold the permission the target endpoint requires.

Establishes a WebSocket connection that streams job feedback messages. When `job_id` is provided, only feedback for that
specific job is sent. When omitted, all job feedback is streamed.

**Message Types:**

All messages are structured with a `type` field for consistent handling:

- **Connected**:
  ```json
  {
    "type": "connected", 
    "message": "Job feedback stream connected"
  }
  ```
  Or for specific job:
  ```json
  {
    "type": "connected", 
    "message": "Connected to job {job_id} feedback stream"
  }
  ```

- **Pong Response**:
  ```json
  {"type": "pong"}
  ```

- **Error Messages**:
  ```json
  {
    "type": "error", 
    "error": "Error description"
  }
  ```

- **Job Feedback**:
  ```json
  {
    "type": "job_feedback",
    "feedback": {
      "job_id": "stream-id-12345",
      "worker_id": "worker-uuid",
      "job_type": "StartVm",
      "status": "Started",
      "timestamp": "2024-01-15T10:30:00Z"
    }
  }
  ```

  Or for progress/completion:
  ```json
  {
    "type": "job_feedback", 
    "feedback": {
      "job_id": "stream-id-12345",
      "worker_id": "worker-uuid",
      "job_type": "CreateVm",
      "status": {
        "Completed": {
          "result": "VM 456 created successfully for user 123"
        }
      },
      "timestamp": "2024-01-15T10:35:00Z"
    }
  }
  ```

### Discount Management

All endpoints require the `discount` resource permissions. A discount's eligibility **and** its
effect are one CEL expression (`rule`) returning a decision map; the result is clamped in Rust
(percent `0..=100`, amount `>= 0` and never more than the order total), so a badly written rule
cannot over-discount an order.

Rule examples (note the **quoted map keys** — a bare `{percent: 10}` is a CEL variable reference and
fails to evaluate):

```
{'percent': 10}
order.amount >= 5000 ? {'percent': 10} : {}
order.intervals >= 12 ? {'percent': 15} : order.intervals >= 6 ? {'percent': 10} : {}
order.amount >= 10000 ? {'amount': 500, 'currency': 'EUR'} : {}
user.country == 'IRL' && history.orders == 0 ? {'percent': 20} : {}
```

Context available to a rule (read-only, money in minor units):

| Variable | Fields |
|---|---|
| `order` | `amount`, `currency`, `intervals`, `interval_type` (`hour`/`day`/`month`/`year`), `is_new`, `items` |
| `user` | `id`, `country` (ISO alpha-3, may be null) |
| `history` | `orders` (settled payment count) |
| `now` | unix timestamp (seconds) |

`order.items` is the order's lines, each with `line_item_id`, `name`, `amount` (the line's price for
one interval), `setup_amount`, and a `type` tag plus that product's own fields — `vm` (`vm_id`, `template_id`, `region_id`, `cpu`, `memory`, `disk_size`,
`disk_type`, `ip4_count`, `ip6_count`), `app` (`deployment_id`, `app_id`, `cluster_id`,
`resource_multiplier`), `ip_range` (`subscription_id`, `cidr`), `asn_sponsoring`
(`subscription_id`, `asn`, `registry`), `dns_hosting`, `marketplace_node_fee` (`node_id`). The
`type` is always accurate; detail that does not exist yet (an IP range is allocated only when the
first payment settles) is null. `template_id: null` on a `vm` line means a custom build. Line
`amount`/`setup_amount` are converted into the payment currency and are the line's **list price**;
for a VPS line the charge is recomputed at payment time from the cost plan and the machine's IP
assignments, so use `order.amount` for a minimum-spend threshold. CEL's `exists`/`all`/`size()` are available:

```
order.items.exists(i, i.type == 'vm' && i.template_id == 3) ? {'percent': 10} : {}
order.items.all(i, i.type == 'vm' && i.cpu >= 8) ? {'percent': 5} : {}
```

Decision fields: `percent` (int), `amount` (int, minor units), `currency` (string, required with
`amount`). `{}`, `null` and `false` all mean "does not apply". Any other return type is an error and
applies no discount.

#### List Discounts

```
GET /api/admin/v1/discounts
```

Required Permission: `discount::view`

Query Parameters:

- `company_id`: number (required) - discounts are per-company
- `limit`: number (optional, default 50, max 100)
- `offset`: number (optional, default 0)

Returns a paginated list of `AdminDiscountInfo`:

```json
{
  "data": [
    {
      "id": 3,
      "company_id": 1,
      "code": "SAVE10",
      "name": "Black Friday 2026",
      "rule": "order.amount >= 5000 ? {'percent': 10} : {}",
      "valid_from": "2026-11-27T00:00:00Z",
      "valid_to": "2026-12-01T00:00:00Z",
      "usage_limit": 500,
      "used_count": 42,
      "per_user_limit": 1,
      "active": true,
      "created": "2026-11-01T09:00:00Z",
      "given_away": [{ "currency": "EUR", "amount": 42000 }]
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

`given_away` is what the campaign has cost so far, per currency, in minor units. It is a list
because redemptions are recorded in the currency the customer paid in.

#### Get Discount

```
GET /api/admin/v1/discounts/{id}
```

Required Permission: `discount::view`

Returns a single `AdminDiscountInfo`.

#### Create Discount

```
POST /api/admin/v1/discounts
```

Required Permission: `discount::create`

```json
{
  "company_id": 1,
  "code": "SAVE10",
  "name": "Black Friday 2026",
  "rule": "{'percent': 10}",
  "valid_from": "2026-11-27T00:00:00Z",
  "valid_to": "2026-12-01T00:00:00Z",
  "usage_limit": 500,
  "per_user_limit": 1,
  "active": true
}
```

- `code` is required and must be unique across all companies (a customer types a code without
  choosing a company). It is stored and matched exactly, with surrounding whitespace trimmed.
- `rule` is validated by compiling it; an invalid expression is rejected with the parse error.
- `valid_from` defaults to now; `valid_to` is optional and must be after `valid_from`.
- `usage_limit` / `per_user_limit` are `null` for unlimited. `active` defaults to `true`.

#### Update Discount

```
PATCH /api/admin/v1/discounts/{id}
```

Required Permission: `discount::update`

All fields optional: `code`, `name`, `rule`, `valid_from`, `valid_to`, `usage_limit`,
`per_user_limit`, `active`. `used_count` cannot be edited — it is owned by redemption, and an edit
able to rewrite it would reopen an exhausted campaign by accident. To stop a campaign, set
`active: false`.

#### Delete Discount

```
DELETE /api/admin/v1/discounts/{id}
```

Required Permission: `discount::delete`

Fails once the discount has been redeemed, because its redemption rows are the record of what the
campaign cost. Deactivate instead.

#### List Discount Redemptions

```
GET /api/admin/v1/discounts/{id}/redemptions
```

Required Permission: `discount::view`

Query Parameters: `limit` (default 50, max 100), `offset` (default 0)

Returns a paginated list, newest first:

```json
{
  "data": [
    {
      "id": 91,
      "discount_id": 3,
      "user_id": 34,
      "subscription_payment_id": "<hex payment hash>",
      "amount_off": 1000,
      "currency": "EUR",
      "redeemed_at": "2026-11-28T12:00:00Z"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

#### Preview Discount Rule

```
POST /api/admin/v1/discounts/preview
```

Required Permission: `discount::create`

Evaluates a rule against a sample order without saving anything, so raw CEL can be checked before
customers meet it.

```json
{
  "rule": "order.amount >= 5000 ? {'percent': 10} : {}",
  "order": {
    "amount": 10000,
    "currency": "EUR",
    "intervals": 1,
    "interval_type": "month",
    "is_new": true,
    "country": "IRL",
    "orders": 0,
    "items": [
      {
        "line_item_id": 1,
        "name": "VPS",
        "amount": 10000,
        "setup_amount": 0,
        "type": "vm",
        "vm_id": 1,
        "template_id": 1,
        "region_id": 1,
        "cpu": 2,
        "memory": 4294967296,
        "disk_size": 85899345920,
        "disk_type": "ssd",
        "ip4_count": 1,
        "ip6_count": 1
      }
    ]
  }
}
```

`order` and each of its fields are optional; omitted fields fall back to a representative sample
(a new 100.00 EUR monthly order for an Irish customer with no order history, containing one
standard 2-core VM line). Supply `items` to try a rule against a custom build, a multi-line order,
or a non-VM product.

```json
{
  "data": {
    "applies": true,
    "percent": 10,
    "amount": null,
    "currency": null,
    "amount_off": 1000,
    "error": null
  }
}
```

`amount_off` is what the sample order would actually be reduced by, after clamping. `error` carries
the reason when a rule fails to evaluate, returns a non-decision type, or names a currency other
than the sample order's — the preview quotes no exchange rates, because it has no payment method.

### Referral Program Management

All endpoints require the `referral` resource permissions. Responses never expose
NWC connection secrets (the NWC connection lives on the user's payment method).

#### List Referrals

```
GET /api/admin/v1/referrals
```

Required Permission: `referral::view`

Query Parameters:

- `limit`: number (optional, default 50, max 100)
- `offset`: number (optional, default 0)
- `search`: string (optional) - substring match on referral code, or a 64-char hex user pubkey

Returns a paginated list of `AdminReferralInfo`:

```json
{
  "data": [
    {
      "id": 12,
      "user_id": 34,
      "user_pubkey": "<hex>",
      "code": "ALPHA123",
      "address": "user@domain.com",
      "mode": "lightning_address",
      "referral_rate": 12.5,
      "payout_threshold": null,
      "auto_payout_approved": false,
      "created": "2026-07-18T10:00:00Z",
      "outstanding_total_msat": 30000000,
      "paid_total_msat": 125000000
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

`referral_rate` is the per-referrer commission override (whole %); `null` means the referred VM's `company.referral_rate` default applies.

`outstanding_total_msat` is everything still owed across currencies, valued in millisats at current rates (the same figure as on the detail endpoint). `paid_total_msat` is the sum of paid payouts as sent, with any non-BTC transfer valued at the current rate. Currencies with no rate are left out of both.

`auto_payout_approved` is false for every new referrer. Until an admin sets it, commission accrues but the payout job does not pay it.

#### Get Referral Detail

```
GET /api/admin/v1/referrals/{id}
```

Required Permission: `referral::view`

Returns the referral plus per-currency earned commission, the outstanding balance, payout history and counts:

```json
{
  "data": {
    "id": 12,
    "user_id": 34,
    "user_pubkey": "<hex>",
    "code": "ALPHA123",
    "address": "user@domain.com",
    "mode": "lightning_address",
    "referral_rate": 12.5,
    "payout_threshold": null,
    "auto_payout_approved": true,
    "created": "2026-07-18T10:00:00Z",
    "earned": [ { "currency": "BTC", "amount": 5000 } ],
    "balances": [
      { "currency": "BTC", "earned": 5000, "settled": 0, "outstanding": 5000, "outstanding_msat": 5000 },
      { "currency": "EUR", "earned": 2000, "settled": 1000, "outstanding": 1000, "outstanding_msat": 10000000 }
    ],
    "outstanding_total_msat": 10005000,
    "paid_total_msat": 5000,
    "payouts": [
      { "id": 1, "amount": 5000, "fee": 0, "currency": "BTC", "sent_amount": 5000, "sent_fee": 0, "sent_currency": "BTC", "rate": 1.0, "rate_collected": null, "created": "2026-07-18T11:00:00Z", "is_paid": true, "mode": "lightning_address", "output": "lnbc...", "pre_image": "<hex>" }
    ],
    "referrals_success": 3,
    "referrals_failed": 1
  }
}
```

`earned` is commission (`(first payment - refunds against it) * effective_rate%`) aggregated per currency (keys upper-cased). VMs owned by the referrer themselves earn nothing.

`balances` nets each earned currency against what has already been paid **or reserved** in it (`settled` = payout `amount + fee`, matched on the currency a payout *settles*, not the one it sent) and values the remainder in millisats at current rates. `outstanding_msat` is `null` when no rate is available for that currency, and such balances are excluded from the total.

`outstanding_total_msat` is what the referrer is owed across every currency, in millisats — the exact figure the payout threshold is judged against. Compare it directly with `payout_threshold * 1000` (and the system minimum, `min-payout-sats` / `min-onchain-payout-sats` / `min-fiat-payout-sats` × 1000) to see whether the next payout run will pay this referrer.

#### Update Referral (code / commission override)

```
PATCH /api/admin/v1/referrals/{id}
```

Required Permission: `referral::update`

Body:

```json
{
  "code": "OLDCODE1",
  // Rename the referral code, or omit to leave unchanged. Used to relink a
  // user's enrollment to a historical `vm.ref_code` that was tracked before
  // the user auto-generated their own code. Must be non-empty and not already
  // in use by another referral.
  "referral_rate": 12.5,
  // Set (number, >= 0), clear to company default (null), or omit to leave unchanged
  "payout_threshold": 50000,
  // Set (number, satoshis), clear to system minimum (null), or omit to leave unchanged. Admin override is not bounded by the system minimum.
  "auto_payout_approved": true
  // Approve (true) or revoke (false) automated payouts, or omit to leave unchanged.
}
```

#### List Referred VMs

```
GET /api/admin/v1/referrals/{id}/usage?limit={limit}&offset={offset}
```

Required Permission: `referral::view`

One row per referred VM that made a first payment, most recent first. `limit` defaults to 50 (max 100).

```json
{
  "data": [
    {
      "vm_id": 812,
      "user_id": 977,
      "created": "2026-10-01T09:00:00Z",
      "amount": 8400,
      "refunded": 0,
      "currency": "EUR",
      "effective_rate": 33.0,
      "commission": 2772
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

`amount` is the VM's first payment and `refunded` the total refunded against it, both in the smallest unit of `currency`. `commission = (amount - refunded) * effective_rate%`.

#### Remove Referred VM

```
DELETE /api/admin/v1/referrals/{id}/usage/{vm_id}
```

Required Permission: `referral::delete`

Clears the VM's referral code so it stops earning this referrer commission. Commission already paid on it then nets against the referrer's future earnings. Returns `404` when the VM was not referred by this referral.

#### List Referral Payouts

```
GET /api/admin/v1/referrals/{id}/payouts
```

Required Permission: `referral::view`

Returns an array of payout records (`AdminReferralPayoutInfo`), most recent first. Each record carries `fee` (the network/routing fee charged to the referrer, debited from their balance), `mode` (`lightning_address`/`nwc`/`on_chain`), and `output` (a BOLT11 invoice for Lightning payouts, or the on-chain outpoint `"{txid}:{vout}"` for on-chain payouts; batched rows share the txid but carry distinct vouts).

A payout has two sides. The **settled** side (`amount`, `fee`, `currency`) is what it discharges against the earned balance; commission nets in the currency it was earned in. The **sent** side (`sent_amount`, `sent_fee`, `sent_currency`) is what actually left the wallet. `rate` is settled-currency standard units per one sent-currency standard unit, and `rate_collected` is when that rate was quoted. When no conversion happened the two sides are equal, `rate` is `1` and `rate_collected` is `null`.

#### Create Referral Payout

```
POST /api/admin/v1/referrals/{id}/payouts
```

Required Permission: `referral::create`

Creates a manual payout record (e.g. reconciling an out-of-band payment).

```json
{
  "amount": 5000,
  // Required - settled amount, smallest unit of `currency`, > 0
  "currency": "BTC",
  // Required - the currency the commission was earned in; this is what the payout nets against
  "fee": 0,
  // Optional - fee charged to the referrer, smallest unit of `currency` (default 0)
  "sent_currency": "BTC",
  // Optional - currency actually transferred; omit (or repeat `currency`) when nothing was converted
  "sent_amount": 5000,
  // Required when `sent_currency` differs from `currency` - smallest unit of `sent_currency`, > 0
  "sent_fee": 0,
  // Optional - fee as the network charged it, smallest unit of `sent_currency` (default 0)
  "rate": 90000.0,
  // Required when `sent_currency` differs from `currency` - settled-currency standard units per one sent-currency standard unit, > 0. Rejected when the currencies are the same.
  "rate_collected": "2026-07-28T17:00:00Z",
  // Optional - when the rate was quoted (defaults to now for a converted payout). Rejected when the currencies are the same.
  "output": "lnbc...",
  // Optional - payout output reference (BOLT11 invoice or on-chain outpoint)
  "mode": "lightning_address",
  // Optional - payout mode (lightning_address|nwc|on_chain), default lightning_address
  "is_paid": false
  // Optional - mark already paid (default false)
}
```

#### Update / Reconcile Referral Payout

```
PATCH /api/admin/v1/referrals/{id}/payouts/{payout_id}
```

Required Permission: `referral::update`

```json
{
  "is_paid": true,
  // Optional - mark paid/unpaid
  "output": "lnbc... | <txid>:<vout>",
  // Optional - set (string) or clear (null) the payout output reference
  "mode": "on_chain",
  // Optional - change the payout mode (lightning_address|nwc|on_chain)
  "pre_image": "<hex>"
  // Optional - set (hex, 32 bytes) or clear (null) the payment preimage
}
```

> **Automated on-chain payouts** (referrer `mode` = `on_chain`) are sent by a worker that batches **every eligible on-chain referrer into a single send-many transaction**. The **network fee is charged to the referrers**: the transaction fee is split across the batch in proportion to each payout and recorded in `fee`, debited from the referrer's balance (which may go negative, recovered from future referrals). Before broadcasting, the next-block fee rate is fetched from mempool.space and the batch is **deferred if it exceeds `max-onchain-fee-per-vbyte`** (default 50). Eligibility uses the `min-onchain-payout-sats` threshold (default 1000). Rows from one batch share the txid but carry distinct vouts in their `outpoint`.

### Marketplace Node Management

Operator-run compute nodes. Two resources on purpose: `marketplace_node` covers
placement state (approve, suspend, drain, trust tier) and `marketplace_operator`
covers money (revenue-share override, payout configuration). Stopping a
misbehaving node does not require the ability to change what somebody is paid.

Nodes are registered by their operator through the customer API and land in
`pending`. Approval is the only transition into `approved`, and it is the only
place the gates are enforced.

#### List Nodes

```
GET /api/admin/v1/marketplace/nodes
```

Required Permission: `marketplace_node::view`

Query Parameters:

- `limit`: number (optional, default 50, max 100)
- `offset`: number (optional, default 0)
- `status`: string (optional) - `pending` | `approved` | `suspended` | `draining`. Use `pending` for the review queue.
- `operator_id`: number (optional)

Returns a paginated list of `AdminMarketplaceNodeInfo`, newest first. Each entry
carries `fee_paid` (whether the one-off listing fee has settled),
`fee_subscription_id`, `tls_fingerprint` (hex, `null` when the node cannot be
reached) and `host_id` (the backing host, `null` until approval creates it).
Node tokens are never returned — LNVPS keeps no copy of them.

#### Get Node

```
GET /api/admin/v1/marketplace/nodes/{id}
```

Required Permission: `marketplace_node::view`

#### Get Live Node Status

```
GET /api/admin/v1/marketplace/nodes/{id}/status
```

Required Permission: `marketplace_node::view`

Calls the node and returns what it says about itself *now* — its daemon
version, its tunnel (up, seconds since the last handshake, MTU), its bridge,
its forwarding knobs, how many guest addresses it is routing, and its packet
filter (available, loaded, layer 2 isolation, guest bindings, the ruleset tag
the kernel is enforcing, and how many packets it has dropped for claiming an
address the guest was not assigned).

Live rather than remembered: the stored `last_seen` says a node *was* there,
which is not the question anyone is asking when a customer's VM is unreachable.
It is also the only way to see a node's data plane before it has been enabled,
which is what debugging a failed approval needs.

The call is signed with LNVPS's nostr identity — the same account customers DM
for support (`npub1lnvps32qq2nvg75cqwflq4y6cmnzn55d26ypzjakpkp3khqcx2ns7t7vjj`),
configured as `nostr.nsec` — and the node's certificate is checked against the
fingerprint it registered, so both ends are authenticated. Nodes are built to
obey that key's public half, so an operator can verify what their binary trusts
against an account that publicly answers.

#### Get Node Probe History

```
GET /api/admin/v1/marketplace/nodes/{id}/health?limit=50&offset=0
```

Required Permission: `marketplace_node::view`

What probe VMs found on this node, newest first. LNVPS periodically builds a
real VM on a marketplace node through the ordinary customer path, logs into it,
measures it and destroys it; each row is one of those runs.

Every row carries `passed`, and on a failure the reason verbatim — an admin
deciding whether to suspend somebody's hardware needs what actually happened,
not a category. Successful rows carry `provision_ms` (asking for the VM to being
able to log in, which is what a customer waits through), `memory_mb` (memory the
guest allocated **and touched**, so a host that overcommits is visible),
`disk_write_mb` and `disk_read_mb`.

Each row also states the shape it measured — `cpu`, `memory_bytes`,
`disk_bytes`, `image`. Regions sell different templates, so raw numbers compared
across nodes would rank machines by what LNVPS happened to ask them for. The
shape is stored with the result rather than looked up, so a template edited
later cannot change what an old measurement appears to say.

A series rather than a verdict, because that is the question an admin actually
has: one bad run is a bad afternoon — a backup job, a noisy neighbour — and a
node worth suspending is one whose numbers have been getting worse. Failures are
rows too, since a node that never completes a probe is indistinguishable from
one nobody probed unless they are written down.

Remembered rather than live, unlike `/status`: these are measurements that were
made, and re-running one on demand would put real load on an operator's machine
because somebody opened a page.
Failures are returned verbatim — "connection refused", "certificate does not
match the pin", "clock is 400s out" each send an operator somewhere different,
where a generic 502 sends them nowhere.

Errors: `400` when the node has no host yet (not approved), when this
deployment has no nostr identity configured, or when the node cannot be reached.

```json
{
  "version": "0.4.7",
  "dataplane": {
    "tunnel_up": true,
    "last_handshake_secs": 3,
    "tunnel_mtu": 1420,
    "bridge_up": true,
    "forwarding4": true,
    "forwarding6": true,
    "routed_guests": 4,
    "firewall": {
      "available": true,
      "present": true,
      "isolated": true,
      "bindings": 4,
      "ruleset": "lnvps:9f2c1a04bb7e5d63",
      "spoofed_packets": 0
    }
  }
}
```

#### Approve Node

```
POST /api/admin/v1/marketplace/nodes/{id}/approve
```

Required Permission: `marketplace_node::update`

Body:

```json
{
  "region_id": 1,
  // Required on a node's first approval, ignored when re-approving one that
  // already has a host (moving a host between regions would move its IP space)
  "name": "operator-rack-1",
  // Optional - host name; defaults to the operator's own label for the node
  "trust_tier": "verified",
  // Optional - untrusted|verified|partner; omitted leaves the node's current tier
  "cpu": 0,
  "memory": 0,
  // Optional - total cores / bytes the host may sell. Both default to 0, which
  // is a host that takes nothing: real figures arrive with node telemetry
  "load_cpu": 1.0,
  "load_memory": 1.0,
  "load_disk": 1.0
  // Optional - overcommit factors, default 1.0 (no overcommit)
}
```

Approval is refused when:

- the node has no pinned TLS certificate (every control call would fail closed);
- the region's company charges a listing fee and it has not been paid;
- the fee was paid to a different company than the region being approved into.

The backing host is created **disabled** and with an **empty control address**:
the node is reachable only over its data-plane tunnel, which does not exist yet.

#### Update Node (suspend / drain / trust tier)

```
PATCH /api/admin/v1/marketplace/nodes/{id}
```

Required Permission: `marketplace_node::update`

Body:

```json
{
  "status": "suspended",
  // Optional - suspended|draining. `approved` is rejected here: use the approve
  // endpoint, which is where the fee and certificate gates live
  "trust_tier": "partner"
  // Optional - untrusted|verified|partner
}
```

Suspending or draining a node also disables its backing host, so placement stops
immediately rather than depending on the scheduler reading node status.

#### Delete Node (reject / remove)

```
DELETE /api/admin/v1/marketplace/nodes/{id}
```

Required Permission: `marketplace_node::delete`

There is no `rejected` state: the registration is deleted, so an operator whose
hardware was turned away can fix what was wrong and register the same machine
again. A node that still backs a host is refused — drain it and remove the host
first.

#### List Operators

```
GET /api/admin/v1/marketplace/operators
```

Required Permission: `marketplace_operator::view`

Query Parameters: `limit`, `offset`. Returns a paginated list of
`AdminMarketplaceOperatorInfo` (`rate`, `mode`, `address`, `payout_threshold`,
`enabled`, `node_count`), newest first.

#### Get Operator

```
GET /api/admin/v1/marketplace/operators/{id}
```

Required Permission: `marketplace_operator::view`

#### Update Operator (revenue share / payout)

```
PATCH /api/admin/v1/marketplace/operators/{id}
```

Required Permission: `marketplace_operator::update`

Body:

```json
{
  "rate": 30.0,
  // Set (0-100, whole percent), clear to the company default (null), or omit
  "payout_threshold": 50000,
  // Set (satoshis), clear to the system minimum (null), or omit
  "address": "operator@example.com",
  // Set, clear (null), or omit. Meaning depends on `mode`
  "mode": "lightning_address",
  // Optional - lightning_address|nwc|account_credit|on_chain
  "enabled": false
  // Optional - stop or resume placement across every node this operator owns,
  // without deleting anything or withholding earnings already accrued
}
```

### Tunnel Pools

Where tunnel inner addresses are allocated from — the tunnel equivalent of an
`ip_range`. A pool names the route server that terminates the peers, the region
whose nodes may use it, the socket the data plane listens on, and the blocks
that node addresses are carved out of.

**LNVPS manages the interface.** Creating a pool generates its WireGuard
keypair, stores the private key encrypted, and configures the interface on the
route server; editing one re-applies it; deleting one removes it. The interface
is named `wgln<id>` from the pool's own id and is not settable: a route server
also carries interfaces LNVPS did not configure, and a fixed prefix keeps a
managed interface from being confused with — or clobbering — one of those. A
stored name could also be edited to point at an interface the pool does not own,
which the next sync would rewrite. An admin never
pastes key material for an interface they configured by hand — a pool that only
*recorded* somebody else's public key could describe an interface but never
create one, and there would be no way to rebuild it after the machine is
reinstalled. The private key is never returned by any endpoint.

Under the `router` resource: a pool is part of a route server's configuration,
and anyone who can edit the router can already reconfigure the same interface by
hand.

#### List Tunnel Pools

```
GET /api/admin/v1/tunnel_pools
```

Required Permission: `router::view`

Query Parameters: `limit` (default 50, max 100), `offset`, `region_id`.

Returns a paginated list of `AdminTunnelPoolInfo`. `links_used` is how many
nodes are already placed; `links_total` is what the **smaller** of the two
blocks can supply, because a dual-stack pool hands out one address of each
family together — reporting the roomier block would promise capacity that cannot
be allocated.

A node takes a single address (`/32` or `/128`), not a link: WireGuard is layer
3 and point-to-point, so the node needs no gateway on its side and a
point-to-point link would spend two addresses describing something that needs
one. The route server holds **one** address for the whole pool, carrying the
block's own prefix so every node in it is on-link — an address per node would
put thousands of addresses on a single interface for a /16 pool. That block's
network address, the route server's address after it, and (on IPv4) its
broadcast address are reserved, which is why a /24 places 253 nodes rather than
256. `endpoint` is derived from `listen_addr` and `listen_port` (IPv6
bracketed) so what a peer is told to dial cannot disagree with the socket that
was configured.

#### Get / Create / Update / Delete Tunnel Pool

```
GET    /api/admin/v1/tunnel_pools/{id}
POST   /api/admin/v1/tunnel_pools
PATCH  /api/admin/v1/tunnel_pools/{id}
DELETE /api/admin/v1/tunnel_pools/{id}
```

Required Permissions: `router::view` / `router::create` / `router::update` /
`router::delete`

Create body:

```json
{
  "router_id": 3,
  "region_id": 1,
  "name": "lon marketplace",
  "listen_addr": "rs1.example.com",
  // The address peers send to. An address, not host:port and not a URL
  "listen_port": 51820,
  // Optional, defaults to 51820. Unique per route server: a WireGuard
  // interface listens on every local address at its port, so two interfaces
  // collide over the port, not the address
  "private_key": "<base64>",
  // Optional. Omitted (the normal case) generates a keypair. Supply one only
  // to adopt an interface that already exists; the public half is always
  // derived, never accepted
  "cidr4": "10.66.0.0/16",
  "cidr6": "fd00:66::/48",
  // Inner blocks links are carved from; at least one is required
  "keepalive": 25,
  "mtu": 1420,
  // Optional, defaults to 1420 — 1500 less WireGuard's overhead
  "enabled": true
}
```

PATCH takes the same fields, all optional, **except `router_id`**: moving a pool
to another route server would leave every tunnel carved from it pointing at an
interface that does not exist there. `interface` is returned but never accepted,
being derived from the pool id. Sending `private_key` re-keys the
interface, which cuts every node holding the old public key until it re-reads
its configuration — so it happens only when the field is present, never as a
side effect of an unrelated edit; a blank value generates a fresh pair. Blocks
are stored normalised to their network address, must match their column's
address family, and cannot be shrunk or removed while a tunnel allocated from
them still sits inside. Delete is refused while any tunnel remains in the pool,
and otherwise removes the interface from the route server as well.

#### Sync Tunnel Pool

```
POST /api/admin/v1/tunnel_pools/{id}/sync
```

Required Permission: `router::update`

Re-applies the pool's interface on its route server and returns a
`JobResponse`. Create and update queue this automatically; the endpoint exists
because the push fails for reasons that have nothing to do with the pool — a
rebuilt route server, a rotated SSH key, a box that is down — and the fix is to
try again rather than to edit the row.

The sync is a **push**: LNVPS holds the interface's key material, so the
database is the desired state. An interface that already matches is left alone,
because re-applying recreates it and would drop every peer on it; one whose key
or port has drifted is re-applied, and a pool whose stored keypair does not
agree with itself is refused rather than configured into something no node could
connect to.

The sync then **reconciles the pool's peers**: every tunnel allocated from the
pool is configured on the interface with its `AllowedIPs`, the route server gets
its own address on the pool, and each guest address is routed down
the interface. This always runs, and it matters most right after the interface
was created or re-applied — that is a fresh interface with no peers at all, and
every node on it is cut until they are put back.

Peers are reconciled again on the routine router poll, so a peer wiped by a
reboot, a stale key nobody removed, or a guest address assigned since the last
push is corrected without an admin doing anything. A peer on an LNVPS-managed
interface that no allocation accounts for is **removed**: `wgln*` interfaces are
LNVPS's, so an unclaimed key there is either a revoked node or somebody else's.

### VM Add-on Prices

The catalog of paid VM extras, one row per region and kind. `kind` is `snapshot` (one snapshot slot). `monthly_amount` is the price of one unit per month in `currency`'s smallest unit; it is scaled to each VM's billing interval and converted to the subscription's currency. Use a milli currency such as `MEUR` for prices below a cent an hour. `max_quantity` caps what one VM can buy. Turning `enabled` off stops new purchases; VMs keep what they bought.

Required Permission: `vm_addon_price::view`, `::create`, `::update`, `::delete`

```
GET    /api/admin/v1/vm_addon_prices?limit=&offset=
GET    /api/admin/v1/vm_addon_prices/{id}
POST   /api/admin/v1/vm_addon_prices
PATCH  /api/admin/v1/vm_addon_prices/{id}
DELETE /api/admin/v1/vm_addon_prices/{id}
```

`POST` body: `{ "region_id": number, "kind": "snapshot", "currency": string, "monthly_amount": number, "max_quantity": number, "enabled"?: bool }`. A region holds one price per kind.

`PATCH` body: any of `currency`, `monthly_amount`, `max_quantity`, `enabled`. A new price applies to purchases and quantity changes from then on; existing add-on lines keep their amount until changed.

Response: `{ "id", "region_id", "kind", "currency", "monthly_amount", "max_quantity", "enabled", "created" }`

### VPN Services

The VPN product an account subscribes to, and the interfaces that terminate it.
A service is one price, one device allowance, and a set of regions.

What a customer buys is the whole set. A device holds one keypair and one inner
address that is valid on **every** interface linked to the service, and choosing
a region is a client-side choice of which endpoint to dial. That is why linking
an interface is an operation on the service rather than an edit to the pool: a
pool does not record what it is for, and adding one changes what every existing
device can reach.

Under its own `vpn_service` resource rather than `router`, because the price and
the device allowance are pricing decisions that everyone who has already bought
the service is subject to. Revoking one customer's device is not. See
[VPN Subscriptions](#vpn-subscriptions).

#### List VPN Services

```
GET /api/admin/v1/vpn_services
```

Required Permission: `vpn_service::view`

Query Parameters: `limit` (default 50, max 100), `offset`, `include_disabled`
(default true, because an admin listing exists to show what a customer cannot see).

Returns a paginated list of `AdminVpnServiceInfo`. Each carries its `regions`
(one per linked interface, with the endpoint and public key a client dials) and
`subscriptions`, the number of plans sold against it.

#### Get, Create, Update and Delete

```
GET    /api/admin/v1/vpn_services/{id}
POST   /api/admin/v1/vpn_services
PATCH  /api/admin/v1/vpn_services/{id}
DELETE /api/admin/v1/vpn_services/{id}
```

Required Permissions: `vpn_service::view`, `::create`, `::update`, `::delete`.

Create takes `company_id`, `name`, `currency` and `amount`; `interval_amount`
defaults to 1 `month`, `setup_amount` to 0, and `default_device_limit` to 5. A
service is created **off sale** unless `enabled` is passed, because one with no
interfaces linked has no region to connect to.

Update cannot change `company_id`: it decides who is billing, and moving a
service between companies would leave existing plans invoiced by one and priced
by another. Lowering `default_device_limit` does not disconnect anyone already
over the new limit; it stops them adding more.

Delete is **refused while the service has subscribers**: what is owed to
somebody cannot be deleted to tidy up. Retiring a service is `enabled: false`,
which stops new plans without touching paid ones. Deleting one that has no
subscribers unlinks its interfaces (they survive, and stop terminating
anything) and re-pushes each so it stops serving devices whose service is gone.

#### Link and Unlink an Interface

```
POST   /api/admin/v1/vpn_services/{id}/pools/{pool_id}
DELETE /api/admin/v1/vpn_services/{id}/pools/{pool_id}
```

Required Permission: `vpn_service::update`

Linking makes a tunnel pool's region available to **every** device on the
service, and queues a sync so the interface is configured with them.

The interface must carry the **same address block** as the service's others,
which the database enforces: a device holds one address in every region, so an
interface with a different block would route some devices and black-hole the
rest. An interface already terminating another service is refused rather than
silently repointed, because an interface carries one peer set.

Unlinking withdraws the region and re-pushes the interface. Devices keep their
addresses and every other region; the address belongs to the service, and this
only stops one endpoint terminating them.

### VPN Subscriptions

Customer plans and the devices registered against them. Read, and revoke.

There is deliberately **no way to create a plan** here: a plan exists because a
line item was paid for, and one conjured by an admin would be a subscription
nobody is billed for. Nor is there a way to register a device, because a device
is a keypair whose private half never leaves the customer's machine, so an
admin-created one would be a key the customer does not hold.

#### List and Get

```
GET /api/admin/v1/vpn_subscriptions
GET /api/admin/v1/vpn_subscriptions/{id}
```

Required Permission: `vpn_subscription::view`

Query Parameters: `limit` (default 50, max 100), `offset`, `user_id`,
`vpn_service_id`.

Returns `AdminVpnSubscriptionInfo`, including every device with its slot, label,
public key and the address it holds in every region. `active` is whether the
plan is currently paid for, read from the subscription rather than stored: a
plan has no `active` column because lapsing and paying should not need a write.
Devices on an unpaid plan stay allocated and keep their addresses. They are
simply not configured on any interface, so the customer gets them all back on
payment rather than having to re-register each one.

#### Revoke a Device

```
DELETE /api/admin/v1/vpn_subscriptions/{id}/devices/{device_id}
```

Required Permission: `vpn_subscription::delete`

Body: optional `reason`, which is written to the log. The reason is the point of
doing this from an admin console rather than leaving it to the customer.

This is what a stolen laptop needs. The device's tunnel is deleted with it, so
the key stops being configured anywhere, and **every** interface on the service
is re-pushed, because a peer removed from the database but left on one route
server would keep working, which is the failure mode that matters here. The slot is
freed, so the customer can register a replacement immediately.

A device id belonging to a different plan is refused rather than revoked
through the plan in the path.

### Reports

#### Activity Report

```
GET /api/admin/v1/reports/activity
```

Query Parameters:

- `days`: number (optional) - look-back window in days, 1-90, default 7
- `expiring_days`: number (optional) - look-ahead window for expiring VMs in days, 1-90, default 7
- `limit`: number (optional) - max items per list, 1-100, default 20

Required Permission: `analytics::view`

Returns everything that happened since `now - days`. Every list is an object `{ "total": number, "items": [...] }`
where `total` counts every match and `items` holds the newest `limit` of them. Orders whose subscription was never
paid (`is_setup = false`) are left out of the VM, VPN and app lists.

```json
{
  "since": "string (ISO 8601)",
  "expiring_until": "string (ISO 8601)",
  "new_users": { "total": number, "items": [{ "id": number, "pubkey": "string (hex)", "created": "string (ISO 8601)" }] },
  "new_vms": { "total": number, "items": ["AdminVmInfo"] },
  // Paid VMs whose subscription was created in the window, newest first
  "deleted_vms": { "total": number, "items": ["AdminVmInfo + deleted_at + delete_reason"] },
  // Paid VMs with a `deleted` history entry in the window, most recent deletion first.
  // Each item is an AdminVmInfo with two extra fields:
  //   "deleted_at": "string (ISO 8601)", "delete_reason": "string | null"
  "expiring_vms": { "total": number, "items": ["AdminVmInfo"] },
  // Live paid VMs whose expiry falls between `since` and `expiring_until`, soonest first.
  // Includes VMs that already lapsed in the window but have not been deleted yet.
  "new_vpn_subscriptions": { "total": number, "items": ["AdminVpnSubscriptionInfo"] },
  "new_app_deployments": { "total": number, "items": ["AdminAppDeploymentInfo"] },
  "payments": { "total": number, "items": ["AdminSubscriptionPaymentInfo + subscription_name + vm_id + refund_trigger"] },
  // `vm_id`: the VM on the payment's subscription (via its VPS line item), null when there is none.
  // `refund_trigger`: null unless `payment_type` is "Refund", then one of
  //   "owner_delete" (customer deleted the VM; `metadata.refund.by_owner_user_id` set),
  //   "admin_delete" (an admin deleted the VM and the refund was recorded by that admin after the deletion),
  //   "admin" (admin Lightning payout, the row carries the paid invoice),
  //   "manual" (admin recorded a refund made out of band).
  // Paid payments with `paid_at` in the window, newest first. Refunds are included
  // (`payment_type: "Refund"`); their amount is a magnitude to subtract.
  "payment_totals": [
    {
      "currency": "string",
      "payment_type": "Purchase" | "Renewal" | "Upgrade" | "Refund",
      "count": number,
      "amount": number,
      // Sum of amounts in cents/millisats
      "tax": number
    }
  ]
}
```

#### Time Series Report

```
GET /api/admin/v1/reports/time-series
```

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD format
- `end_date`: string (required) - YYYY-MM-DD format
- `company_id`: number (required)
- `currency`: string (optional) - EUR, USD, GBP, CAD, CHF, AUD, JPY, BTC
- `payment_method`: string (optional) - comma separated: lightning, revolut, paypal, stripe, onchain, fixedfloat, gateway. Refunds follow the method of the payment they reverse. The response echoes `payment_methods` when set. Also accepted by `reports/oss` and `reports/vat`.

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2025-01-01",
    "end_date": "2025-12-31",
    "payments": [
      {
        "id": "a1b2c3d4e5f6...",
        "vm_id": 123,
        "created": "2025-01-15T10:30:45Z",
        "expires": "2025-02-15T10:30:45Z",
        "amount": 125000,
        "currency": "USD",
        "payment_method": "lightning",
        "payment_type": "renewal",
        // "purchase" | "renewal" | "upgrade" | "refund"
        "refunded_payment_id": null,
        // set on a "refund" row: the payment it reverses
        "external_id": "inv_12345",
        "is_paid": true,
        "rate": 1.0,
        "time_value": 2592000,
        "tax": 26250,
        "company_id": 1,
        "company_name": "Acme Corp",
        "company_base_currency": "USD",
        "user_id": 456,
        "host_id": 2,
        "host_name": "host-01",
        "region_id": 1,
        "region_name": "US East"
      }
    ]
  }
}
```

**Refunds appear as ordinary rows with `payment_type: "refund"`** (issue #193). Their
`amount`/`tax` are the magnitude returned to the customer, so any total built from this
feed must **subtract** them — the columns are unsigned and the sign lives in the type.
`refunded_payment_id` links back to the payment being reversed.

#### Referral Usage Time Series Report

```
GET /api/admin/v1/reports/referral-usage/time-series
```

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD format
- `end_date`: string (required) - YYYY-MM-DD format
- `company_id`: number (required)
- `ref_code`: string (optional)

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2025-01-01",
    "end_date": "2025-12-31",
    "referrals": [
      {
        "vm_id": 123,
        "ref_code": "PROMO2025",
        "created": "2025-01-15T10:30:45Z",
        "amount": 125000,
        "currency": "USD",
        "rate": 1.0,
        "base_currency": "USD",
        "effective_rate": 10.0,
        "commission": 12500
      }
    ]
  }
}
```

`amount` is the referred VM's first payment; `effective_rate` is the applied commission % (the referrer's per-referrer override if set, else the referred VM's `company.referral_rate`); `commission = amount * effective_rate%` (floored), in `currency` smallest units.

#### Profit/Loss Report

```
GET /api/admin/v1/reports/profit-loss
```

Aggregates paid revenue against tracked resource costs (see *Resource Cost
Tracking*) into per-period profit/loss rows. **All amounts are converted into a
single target currency** (the company's base currency by default) using current
exchange rates, so each period yields one row. Recurring costs are normalized to
each calendar month they are active; `ip_range` per-IP costs are multiplied by
the range's current assigned-IP count.

**Capital expenditure is reported on an accrual basis.** A one-time cost with a
`depreciation_months` useful life is capitalized and expensed straight-line over
that many months from its `billing_start`, and it is the resulting depreciation
— not the cash outlay — that enters `cost_total` and `profit`. The cash outlay is
still reported separately as `cost_one_time` and feeds `cash_flow`. A one-time
cost with no `depreciation_months` is expensed in full in its purchase period
(the behaviour of every cost created before this field existed).

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD
- `end_date`: string (required) - YYYY-MM-DD
- `group_by`: `month` (default) | `year`
- `company_id`: number (optional) - filter the revenue side to one company; `0`/omitted = all companies. Costs are global (not company-scoped) in this version.
- `region_id`: number (optional) - filter both revenue (payment's VM region) and costs (host / IP-range region); `0`/omitted = all regions.
- `currency`: string (optional) - target currency (e.g. `EUR`). Defaults to the selected company's base currency; **required when `company_id` is omitted**.

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2026-01-01",
    "end_date": "2026-12-31",
    "group_by": "month",
    "currency": "EUR",
    "periods": [
      {
        "period": "2026-01",
        "revenue_net": 480000,
        "revenue_tax": 96000,
        "cost_recurring": 8000,
        "cost_depreciation": 6944,
        "cost_one_time": 250000,
        "cost_total": 14944,
        "profit": 465056,
        "cash_flow": 222000
      }
    ]
  }
}
```

**Notes:**

- **Revenue uses each payment's stored historical `rate`** to reconstruct its
  company-base-currency value (never live rates). A further base→report-currency
  step only applies when aggregating companies with different base currencies.
- **Costs** have no stored rate, so they are converted into the report `currency`
  using current exchange rates (BTC-pivoted).
- `cost_total = cost_recurring + cost_depreciation` — the accrual expense total.
  `cost_one_time` is a cash figure and is deliberately **not** part of it.
- `profit = revenue_net - cost_total` and may be negative.
- `cash_flow = revenue_net - cost_recurring - cost_one_time`, i.e. the money that
  actually moved. It differs from `profit` exactly when capex is being
  depreciated, and is signed.
- Depreciation is charged per calendar month starting with the purchase month
  (the purchase day is ignored, so a mid-month purchase still charges a full
  month). Assets bought **before** `start_date` still charge their remaining
  depreciation inside the window.
- **`revenue_net` and `revenue_tax` are net of refunds** recorded in the period, and are
  themselves signed (issue #193): a period that refunded more than it sold reports
  negative revenue. Refunds land in the period they were paid out in, not the period of
  the sale they reverse.
- Amounts are in smallest currency units (cents for fiat, millisats for BTC).
- Recurring-cost month normalization uses ~30.44 days/month for `day` intervals,
  the interval count directly for `month`, and ×12 for `year`.
- Payments/costs in a currency with no available exchange rate are skipped.

#### Renewals / Churn Report

```
GET /api/admin/v1/reports/renewals
```

Per calendar month: what is **due** to renew, what **renewed**, and what
**churned**.

Churn is derived from the subscription's own expiry. `subscription.expires`
advances every time a subscription renews, so a subscription still carrying a
**past** expiry is one that reached its renewal date and never came back.

Churn is dated by that expiry against *now*, **not** by whether the calendar
month has ended: on the 27th, waiting for the month to close would report zero
churn for 26 days of losses that already happened. A subscription that expired
within the last 7 days counts as `pending` rather than lapsed, because the
worker's grace period (1-14 days by subscription age) may still collect.

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD
- `end_date`: string (required) - YYYY-MM-DD. May be in the future: the `due_*`
  half is an outlook.
- `company_id`: number (**required**)
- `region_id`: number (optional) - restrict to subscriptions whose VM is in this region; `0`/omitted = all

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2026-05-01",
    "end_date": "2027-02-28",
    "source_tracking_since": "2026-08-26",
    "periods": [
      {
        "period": "2026-08",
        "complete": true,
        "due": 64,
        "due_auto_capable": 10,
        "due_auto_without_method": 12,
        "due_manual": 42,
        "lapsed": 58,
        "pending": 4,
        "lapsed_never_paid": 0,
        "renewed_subscriptions": 71,
        "churn_rate": 44.96,
        "renewed": 87,
        "renewed_auto": 0,
        "renewed_manual": 0,
        "renewed_unknown": 87
      }
    ]
  }
}
```

The response also carries `cohorts`: signup cohorts and how much of each is
still paid up over time.

```json
"cohorts": [
  { "cohort": "2026-06", "size": 18, "retained": [18, 14, 11, 9], "retained_pct": [100.0, 77.8, 61.1, 50.0] }
]
```

- `retained[n]` is how many of that cohort are still paid through the end of
  month `cohort + n`; `retained[0]` is always `size`.
- Retention is read from the subscription's **paid-through date** (`expires`),
  not from "renewed in month n" — the latter reports an annual subscription as
  churned for eleven months out of twelve.
- Curves are **truncated at the present month**, so a two-month-old cohort has
  three entries rather than twelve zeroes: it has not failed to reach month six,
  it has not got there yet.
- Cohorts look back 12 months further than `start_date`, because a retention
  curve needs the months that produced today's customers.

**Notes:**

- Counted **per subscription**, not per VM — one subscription may carry several VMs.
- `complete` is false for the current and future months. It does **not** gate
  churn — the current month reports the churn that has already settled within
  it, and `complete` only tells a client that the figure is still running.
- `lapsed` counts expiries more than 7 days old that never renewed; `pending`
  counts expiries inside that window, where the renewal decision is still in
  flight. A future expiry is neither.
- `lapsed_never_paid` is an expired subscription whose first payment was never
  confirmed: an abandoned signup, not a lost customer. It is excluded from
  `lapsed` and from the churn rate.
- `due_auto_capable` is the only bucket the worker will actually charge: it
  requires `auto_renewal_enabled` **and** an enabled saved payment method.
  `due_auto_without_method` looks safe on the subscription record and is not —
  it falls through to a manual expiry warning.
- `renewed_unknown` counts renewal payments created before `renewal_source` was
  recorded. It is never folded into `renewed_auto`/`renewed_manual`: an NWC
  auto-renewal settles a Lightning invoice indistinguishably from a customer
  paying one by hand, so it is not recoverable after the fact.
- Renewals are bucketed by payment **creation** date; `due`/`lapsed` by
  subscription expiry date.

#### OSS (One-Stop Shop) VAT Report

```
GET /api/admin/v1/reports/oss
```

Aggregates cross-border EU B2C sales (`tax_treatment = oss_b2c`) by filing
period and destination member state, so the totals can be transcribed onto a
quarterly (or bi-monthly) OSS VAT return. Only **paid** payments are included.
**Refunds are netted off** (issue #193): a refund row carries the same frozen country,
rate and treatment as the payment it reverses, so it subtracts from exactly the bucket
that declared the VAT. `net_total` and `tax_total` are therefore signed and can be
negative when a period refunds more than it sells.
Each row is keyed by `(period, company, destination country, VAT rate)` because
each seller company is a separate VAT-registered entity. Amounts are expressed
in each company's **base currency**, converted from the payment currency using
the exchange rate frozen on the payment at sale time.

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD
- `end_date`: string (required) - YYYY-MM-DD
- `company_id`: number (optional) - filter to one seller company; `0`/omitted = all companies.
- `period`: `quarter` (default, calendar Q1-Q4) | `bimonthly` (two-month buckets B1=Jan-Feb … B6=Nov-Dec).

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2026-01-01",
    "end_date": "2026-03-31",
    "period": "quarter",
    "rows": [
      {
        "period": "2026-Q1",
        "company_id": 1,
        "company_name": "LNVPS",
        "currency": "EUR",
        "country_code": "DEU",
        "vat_rate": 19.0,
        "net_total": 210000,
        "tax_total": 39900,
        "transaction_count": 12
      }
    ]
  }
}
```

**Notes:**

- Only `oss_b2c` lines are counted; `domestic`, `reverse_charge` and
  `out_of_scope` sales are excluded (domestic sales belong on the national VAT
  return, not the OSS return).
- Uses each payment's frozen per-line `tax_breakdown` when present, else the
  payment's summary tax fields when the whole payment was treated as `oss_b2c`,
  with the payment `amount` as the net.
- Payments with no recorded treatment are left out; `GET /api/admin/v1/reports/vat`
  reports them with an inferred country.
- `country_code` is the destination member state (ISO 3166-1 alpha-3).
- Amounts are in smallest currency units (cents for fiat, millisats for BTC).
- Payments whose currency cannot be converted to the company base currency are
  skipped.

#### VAT Report

```
GET /api/admin/v1/reports/vat
```

Every paid sale bucketed by tax treatment, so one call covers both the national
VAT return (the `domestic` rows) and the OSS return (the `oss_b2c` rows). Takes
the same query parameters as the OSS report and follows the same rules: amounts
are in each company's base currency at the rate frozen on the payment, refunds
net off against the bucket they reverse, and `net_total`/`tax_total` are signed.

Rows are keyed by `(period, company, treatment, country, VAT rate, inferred)`.

Query Parameters:

- `start_date`: string (required) - YYYY-MM-DD
- `end_date`: string (required) - YYYY-MM-DD
- `company_id`: number (optional) - filter to one seller company; `0`/omitted = all companies.
- `period`: `quarter` (default) | `bimonthly`.

Required Permission: `analytics::view`

Response:

```json
{
  "data": {
    "start_date": "2026-01-01",
    "end_date": "2026-02-28",
    "period": "bimonthly",
    "rows": [
      {
        "period": "2026-B1",
        "company_id": 1,
        "company_name": "LNVPS",
        "currency": "EUR",
        "treatment": "domestic",
        "country_code": "IRL",
        "vat_rate": 23.0,
        "net_total": 480000,
        "tax_total": 110400,
        "transaction_count": 41,
        "inferred": false
      }
    ]
  }
}
```

**Notes:**

- `treatment` is one of `domestic`, `oss_b2c`, `reverse_charge`,
  `out_of_scope` or `undetermined_default`.
- `inferred: true` marks a payment that recorded no tax treatment, which is
  every payment from before tax calculation shipped. Its country and treatment
  are worked out now from the customer's **current** declared country, IP
  country and VAT number, using the same rules checkout applies, so they may not
  match where the customer was at the time. `vat_rate` and `tax_total` are what
  was actually charged, normally `0`.
- A customer with no country at all lands in `undetermined_default` under the
  seller's country.
- `country_code` is null only for a seller outside the EU VAT area.

#### Fleet Traffic Report

```
GET /api/admin/v1/reports/traffic
```

Which VMs are pushing the traffic, heaviest sender first. Transit is bought in
aggregate, so when the bill or the pipe moves, this is the query that says which
handful of guests moved it.

Required Permission: `analytics::view`.

Query Parameters:

| Parameter | Type | Description |
|---|---|---|
| `start` | string | Inclusive UTC start date, `YYYY-MM-DD`. Default: 1st of the current month |
| `end` | string | Inclusive UTC end date, `YYYY-MM-DD`. Default: last day of the current month |
| `limit` | int | Page size (default `50`, max `100`) |
| `offset` | int | Rows to skip (default `0`) |

A range may span at most 400 days; `end` before `start` is a 400.

Returns the standard paginated envelope. `total` counts **VMs with traffic in
the range**, not daily rows.

```json
{
  "vm_id": 1042,
  "user_id": 88,
  "bytes_in": 8800000000,
  "bytes_out": 41231000000
}
```

Ordered by `bytes_out` descending (ties break on `vm_id`, so paging is stable):
outbound is the direction that costs transit and the direction an allowance
bounds. Traffic belonging to a VM that has since been purged is not reported —
it cannot be attributed to an owner.

Figures come from the hypervisor's per-VM interface counters sampled on the
worker's VM sweep, so they include all egress from the guest's interface, not
only billable internet egress.

#### Per-VM Traffic

```
GET /api/admin/v1/vms/{id}/traffic
```

The admin twin of `GET /api/v1/vm/{id}/traffic`, for investigating one VM
without impersonating its owner. Required Permission: `virtual_machines::view`.
Same `start`/`end` parameters and same 400-day cap as the report above.

```json
{
  "vm_id": 1042,
  "user_id": 88,
  "summary": {
    "transfer_gb": 2000,
    "period_start": "2026-08-01",
    "period_end": "2026-08-31",
    "bytes_out": 41231000000,
    "bytes_in": 8800000000,
    "throttled": false
  },
  "days": [
    { "day": "2026-08-24", "bytes_in": 310000000, "bytes_out": 2250000000 }
  ]
}
```

`summary` always describes the **current** calendar month whatever range was
requested, and is the same object carried by `traffic` on `AdminVmInfo` and on
the customer-facing `VmStatus`. `transfer_gb` is the plan's outbound allowance
(omitted when unmetered). A VM whose `bytes_out` reaches it is limited to
10 Mbit/s until the 1st, and `throttled` is true.

### App Deployments — Catalog & Clusters

Manage the **managed app** catalog (predefined apps deployed on shared Kubernetes
infra) and the clusters they run on. All endpoints require the `app` resource
permissions. An app is defined by a docker-compose-style `compose` YAML; a cluster
references a `region` (which provides the billing company) and an ingress domain.

#### List / Get Apps

```
GET /api/admin/v1/apps
GET /api/admin/v1/apps/{id}
```

Required Permission: `app::view`. The list returns the standard paginated envelope (`{ data, total, limit, offset }`); the single `GET` returns `{ data }`. Query parameters on the list (all optional, combined with AND):

| Parameter | Type | Description |
|---|---|---|
| `limit` | int | Page size (default `50`, max `100`) |
| `offset` | int | Rows to skip (default `0`) |
| `enabled` | bool | Only catalog-enabled (`true`) or disabled (`false`) apps; omit for all |
| `search` | string | Case-insensitive substring match on `name`, `display_name`, `description` |

Ordered `id DESC`. `app` has no soft-delete, so there is no `include_deleted` here — `enabled` is the only visibility filter.

`AdminAppInfo` object(s):

```json
{
  "id": 1,
  "name": "nostr-relay",
  "display_name": "Nostr Relay",
  "description": "A personal Nostr relay",
  "icon": null,
  "repo_url": "https://github.com/hoytech/strfry",
  "category": "Nostr relay",
  "seo_title": null,
  "seo_description": null,
  "tags": [
    { "id": 1, "slug": "nostr", "display_name": "Nostr" },
    { "id": 2, "slug": "relay", "display_name": "Relay" }
  ],
  "compose": "services:\n  relay:\n    image: example/relay:latest\n    ports:\n      - { name: ws, container: 7777, protocol: http, expose: ingress }\n",
  "amount": 1000,
  "currency": "USD",
  "interval_amount": 1,
  "interval_type": "month",
  "setup_amount": 0,
  "enabled": true,
  "created": "2026-07-24T10:00:00Z"
}
```

#### Create App

```
POST /api/admin/v1/apps
```

Required Permission: `app::create`. Body:

```json
{
  "name": "nostr-relay",
  // Required. DNS-safe slug (lowercase letters, digits, hyphens), unique.
  "display_name": "Nostr Relay",
  // Required.
  "description": "A personal Nostr relay",
  // Optional.
  "icon": "https://.../icon.png",
  // Optional.
  "repo_url": "https://github.com/hoytech/strfry",
  // Optional. Canonical source repository URL.
  "category": "Nostr relay",
  // Required. Class of software; free text, see the format contract below.
  "seo_title": "Managed strfry Relay Hosting",
  // Optional override for the public page <title>.
  "seo_description": "...",
  // Optional override for the public page meta description.
  "tags": ["nostr", "relay"],
  // Optional. Grouping-label slugs; every one must already exist.
  "compose": "services: { ... }",
  // Required. docker-compose-style YAML (image/ports/env/volumes).
  "amount": 1000,
  "currency": "USD",
  "interval_amount": 1,
  "interval_type": "month",
  // Required pricing (amount in smallest units; interval_type: hour|day|month|year).
  "setup_amount": 0,
  // Optional one-off setup fee (default 0).
  "enabled": true
  // Optional (default true).
}
```

`name` must be a DNS-safe slug and unique; `display_name`, `compose`, `currency` and `category` are required. `currency` is normalised to upper-case. The `compose` is fully parsed and validated on create/update, and the app's **resource footprint** (`cpu_milli` / `memory_bytes` / `storage_bytes` — Σ service `resources` + volume sizes) is computed from it and returned on `AdminAppInfo` (used for cluster capacity accounting).

**`category` format contract.** `category` is the shortest phrase that is true of this app and not of its neighbour — `Nostr relay` for strfry, `Community Nostr relay` for Pyramid, `Blossom media server` for route96. Free text, stored trimmed, and **never null or empty**: omitting it is `422`, and a blank or whitespace-only value is `400 category is required`. It is rendered verbatim into the public page's `<title>` and `<meta>`, where nothing downstream can repair it, so:

- Sentence case with proper nouns capitalised — `Nostr relay`, not `nostr relay` or `Nostr Relay`.
- No article, no "hosting", no "managed", no trailing punctuation — the public page templates `{display_name} Hosting — Managed {category}` around it.

`seo_title` / `seo_description` are optional per-app overrides for when that template is not good enough, and are null for almost every app. They arrive over the wire and so are never extracted for translation — English-only by construction, which is why `category` carries the general case. Blank strings on either are stored as `null`.

#### Update App

```
PATCH /api/admin/v1/apps/{id}
```

Required Permission: `app::update`. All fields optional (omitted = unchanged); `description`/`icon`/`repo_url`/`seo_title`/`seo_description` accept `null` to clear.

`category` is the exception: it is `NOT NULL`, so there is no null to clear to. Omit it to leave it unchanged, or send a string to set it. An explicit `"category": null` is **refused with `400`** rather than ignored — a client asking to clear a required field must not get `200 OK` and no change — and a blank string is refused the same way as on create, leaving the stored value untouched.

`tags` is a **replace-set** of slugs, not a patch: omit it to leave the set unchanged, send `[]` to clear it, send a list to make that list exact. A repeated slug is one assignment. Every slug must already exist — an unknown one is a `400` naming it, resolved *before* any write, so a rejected patch leaves the existing tags and the rest of the app untouched.

#### App Tags

```
GET    /api/admin/v1/app-tags
GET    /api/admin/v1/app-tags/{id}
POST   /api/admin/v1/app-tags
PATCH  /api/admin/v1/app-tags/{id}
DELETE /api/admin/v1/app-tags/{id}
```

The **controlled vocabulary** behind the `tags` field above, and behind the public `?tag=` filter and `/apps/tag/{slug}` landing pages. Tags are the coarse, many-to-many grouping axis; `category` remains the single specific phrase used to build a page title. See `API_DOCUMENTATION.md` for the public side.

These reuse the **`app`** resource — `app::view` / `app::create` / `app::update` / `app::delete`. There is deliberately no `app_tag` resource: a new enum value would mean an RBAC migration and a permission every existing app-admin role would have to be granted before the feature worked at all.

`AdminAppTagInfo`:

```json
{
  "id": 1,
  "slug": "nip-96",
  "display_name": "NIP-96",
  "description": null,
  "app_count": 1,
  "created": "2026-07-27T09:00:00Z"
}
```

`app_count` counts **enabled** apps only, matching what the public facet endpoint reports — an admin sees the same number a visitor does, and a disabled app carrying the tag is not counted. The list is ordered by `slug` and is not paginated; the vocabulary is small by design.

`POST` body: `slug` (required, unique) and `display_name` (required); `description` optional. `slug` must be URL-safe (lowercase letters, digits, hyphens, no leading or trailing hyphen) because it is a path segment and a query value. `display_name` is **required rather than derived from the slug** — title-casing free text in a client mangles `NIP-96`, `HTTP` and `Git`, which is the whole reason the column exists.

`PATCH` takes `slug`, `display_name` and `description`, all optional (omitted = unchanged). `description` accepts `null` to clear; the other two are `NOT NULL` and have no null to clear to. Renaming a `slug` is allowed but breaks any `/apps/tag/{slug}` URL already indexed — it is there so a typo is fixable, not for casual edits.

`DELETE` **cascades the tag's assignments** and is not refused while the tag is in use — untagging is the point of retiring a tag, and assignment rows are not billable (unlike deleting an app, which is refused while deployments exist). The response reports what the cascade took with it:

```json
{ "data": { "assignments_removed": 4 } }
```

#### Delete App

```
DELETE /api/admin/v1/apps/{id}
```

Required Permission: `app::delete`. Rejected with a `400` while any `app_deployment` row still references the app — **including soft-deleted ones**, which keep their foreign key. The message reports both counts (`2 active, 3 soft-deleted`). Disable the app instead, or, if only soft-deleted deployments remain, purge them (`DELETE /api/admin/v1/app-deployments/{id}` with `purge: true`, `super_admin` only) and retry. Soft-deleted deployments are hidden from `GET /api/admin/v1/app-deployments` unless you pass `include_deleted=true`.

#### App Deployments

```
GET    /api/admin/v1/app-deployments
GET    /api/admin/v1/app-deployments/{id}
PATCH  /api/admin/v1/app-deployments/{id}
DELETE /api/admin/v1/app-deployments/{id}
```

These use the dedicated **`app_deployment`** RBAC resource (distinct from the catalog `app` resource). `AdminAppDeploymentInfo`:

```json
{
  "id": 1,
  "user_id": 42,
  "app_id": 3,
  "cluster_id": 1,
  "resource_multiplier": 1,
  "subscription_line_item_id": 7,
  "name": "my-relay",
  "namespace": "app-1",
  "hostname": "my-relay.apps.lnvps.tld",
  "custom_domain": "blog.example.com",
  "public_port": 25570,
  // Allocated public L4 port for game server apps, null otherwise.
  "custom_domain_verified": true,
  "desired_state": "running",
  "status": "running",
  "status_message": null,
  "config": { "relay_name": "My relay" },
  "usage": {
    "cpu_milli": 300,
    "memory_bytes": 3072,
    "storage_bytes": 5120,
    "collected": "2026-07-28T11:00:00Z",
    "services": [ { "service": "web", "cpu_milli": 100, "memory_bytes": 1024 } ],
    "volumes":  [ { "service": "web", "name": "data", "storage_bytes": 1024 } ]
  },
  "created": "2026-07-25T10:00:00Z",
  "deleted": false
}
```

`usage` is the same object the customer API serves, in the same units as the deployment's quota. It is `null` when nothing has been observed (a deployment that has never run, or a cluster with no Prometheus); `storage_bytes` is independently `null` for a deployment with no volumes. `services[]` and `volumes[]` break the totals down by the keys the cluster enforces limits on — per container, and per PVC — and are empty rather than null when nothing has been collected. It is a sample written on the operator's reconcile pass, so `collected` can be minutes old.

`resource_multiplier` is the deployment's size as a multiple of the catalog app's base footprint and price (`1` = base). The customer raises it via `POST /api/v1/app-deployments/{id}/upgrade`, which is applied only once the prorated upgrade payment settles. It is read-only here — the admin `PATCH` does not accept it, because changing it without a payment would desynchronise the billed price from the provisioned size.

**List** — `GET /api/admin/v1/app-deployments`. Required Permission: `app_deployment::view`. Lists app deployments across all users and clusters, for oversight/support. Excludes the per-deployment `config` (omitted). Returns the standard paginated envelope (`{ data, total, limit, offset }`), ordered `id DESC`. Query parameters (all optional, combined with AND):

| Parameter | Type | Description |
|---|---|---|
| `limit` | int | Page size (default `50`, max `100`) |
| `offset` | int | Rows to skip (default `0`) |
| `user_id` | int | Only this customer's deployments |
| `app_id` | int | Only deployments of this catalog app |
| `cluster_id` | int | Only deployments on this cluster |
| `region_id` | int | Only deployments on any cluster in this region |
| `status` | string | Observed status, read back from the cluster (issue #276): `running` = every replica ready, `pending` = still coming up, `error` = a container will not start (reason in `status_message`), `stopped` = billing/lifecycle (stopped, unpaid or expired), `deleting` = being torn down |
| `desired_state` | string | Desired run state: `running`, `stopped` |
| `search` | string | Case-insensitive substring match on `name`, `hostname`, `custom_domain` |
| `include_deleted` | bool | Include soft-deleted deployments (default `false`) |

Deletion is a soft delete, so `include_deleted=true` is the only way to inspect a torn-down deployment or confirm the teardown happened. Rows returned that way carry `"deleted": true`.

**Get** — `GET /api/admin/v1/app-deployments/{id}`. Required Permission: `app_deployment::view`. Returns a single deployment **including its decrypted `config`** map (which may hold secret values — admin-only). `404` if not found.

**Update** — `PATCH /api/admin/v1/app-deployments/{id}`. Required Permission: `app_deployment::update`. Partial update of `name`, `custom_domain` and/or `config`, mirroring the customer `PATCH /api/v1/app-deployments/{id}` for support/ops fixes. The operator reconciles the change (hostname/ingress, secrets/env/configmap) on its next loop. Request body (all optional — only those present change):

```json
{
  "name": "new-name",               // DNS-safe; unique per cluster
  "custom_domain": "blog.example.com", // set; "" or null clears. A changed
                                       // domain is held (custom_domain_verified
                                       // false) until the operator sees it
                                       // resolve to the deployment hostname
  "config": { "relay_name": "New" }  // validated against the app compose schema; replaces the stored config wholesale
}
```

Returns the updated `AdminAppDeploymentInfo` (including decrypted `config`). `400` for an invalid `name`, a name already in use on the cluster, an invalid `custom_domain`, or missing-required/unknown `config` fields; `404` if not found.

**Delete** — `DELETE /api/admin/v1/app-deployments/{id}`. Required Permission: `app_deployment::delete`. The admin equivalent of the customer delete: the subscription is deactivated (billing and auto-renewal off) and the deployment soft-deleted, and the operator tears down the namespace and its volumes on its next reconcile. Request body (optional):

```json
{
  "purge": false
  // Optional (default false). Permanently remove the deployment row along with
  // its subscription, line items and payment history. super_admin only.
}
```

- A deployment whose **first payment was never confirmed** carries no billing history and is removed entirely by a plain delete — the same rule VMs use. `purge` is only needed for a deployment that has been paid.
- `purge: true` requires the `super_admin` role and is rejected `403` for everyone else. The check runs **before** the lookup, so an unknown id still returns `403`.
- An already soft-deleted deployment can still be purged; a plain delete of one returns `409`.
- A deployment normally owns its subscription outright. In the rare case that the subscription also bills another resource, the billing rows are kept and only the deployment row is removed.
- Purging does not orphan Kubernetes resources: the operator garbage-collects any `app-{id}` namespace whose deployment is absent from its active set, and a purged row is absent exactly like a soft-deleted one.

Returns `{ "data": true }`. `404` if not found.

#### App Clusters

```
GET    /api/admin/v1/app_clusters
GET    /api/admin/v1/app_clusters/{id}
POST   /api/admin/v1/app_clusters
PATCH  /api/admin/v1/app_clusters/{id}
DELETE /api/admin/v1/app_clusters/{id}
```

Required Permissions: `app::view` / `app::create` / `app::update` / `app::delete`. The list returns the standard paginated envelope (`{ data, total, limit, offset }`), ordered `id DESC`. Query parameters on the list (all optional, combined with AND):

| Parameter | Type | Description |
|---|---|---|
| `limit` | int | Page size (default `50`, max `100`) |
| `offset` | int | Rows to skip (default `0`) |
| `enabled` | bool | Only clusters accepting new deployments (`true`) or not (`false`) |
| `region_id` | int | Only clusters in this region |
| `search` | string | Case-insensitive substring match on `name`, `ingress_domain` |

`app_cluster` has no soft-delete, so there is no `include_deleted` here.

`AdminAppClusterInfo` / create body:

```json
{
  "id": 1,
  "name": "eu-central",
  "region_id": 1,
  // Required on create; must reference an existing region (drives billing company).
  "ingress_domain": "apps.lnvps.tld",
  // Required. Wildcard base for deployment hostnames ("{name}.{ingress_domain}").
  "enabled": true,
  "capacity_cpu_milli": 8000,
  "capacity_memory_bytes": 8589934592,
  "capacity_storage_bytes": 107374182400,
  // Static total capacity available for deployments (millicores / bytes / bytes).
  // A cluster with 0 capacity accepts no deployments (1:1, no overcommit).
  "dns_server_id": 1,
  "dns_zone_id": "cloudflare-zone-id",
  // Optional. When both are set the operator publishes SRV records for L4
  // (game server) deployments on a non-default port in this zone, and removes
  // them on deletion. `null` on PATCH clears.
  "created": "2026-07-24T10:00:00Z"
}
```

Delete is rejected with a `400` while any `app_deployment` row still references the cluster, soft-deleted ones included — same rule and same purge-then-retry path as [Delete App](#delete-app).

### Support Agent Conversations

What the support agent has said to customers, and what it remembers of them.

A conversation is a thread hung off a namespaced `conversation_key`. Every
private channel for one account shares a thread (`user:<id>`), so email and live
chat are one continuous history; an unrecognised sender gets `email:<addr>` or
`pubkey:<hex>`. Public Nostr mentions get their own `nostr:<hex>` namespace and
are **never** merged into the private thread — a kind-1 reply is readable by the
whole relay network, and a shared thread would let the agent quote a privately
reported billing detail into a public post. The namespace is returned as `kind`
so a client does not have to parse the key to tell those apart.

The transcript is append-only: it is also the training corpus, and there is no
endpoint here that edits or deletes a message.

`summary` and `compacted_upto` are the agent's *memory*, which is a different
thing from the transcript. The summary stands in for everything at or below the
watermark and messages above it are replayed verbatim, so those two fields are
exactly what the model sees on the next turn. They are the only mutable state
in this section.

`support_agent` is its own permission resource rather than part of `users`: a
transcript carries whatever a customer pasted into a support request, which is a
wider disclosure than the account fields `users::view` implies.

#### List Conversations

```
GET /api/admin/v1/agent/conversations
```

Required Permission: `support_agent::view`

Query Parameters:

- `limit`: number (optional, default 50, max 100)
- `offset`: number (optional, default 0)
- `user_id`: number (optional) - only threads belonging to this resolved account
- `search`: string (optional) - substring match against `conversation_key`, including the namespace, so `nostr:` selects every public thread

Returns a paginated list of `AdminAgentConversationInfo`, most recently active
first.

There is deliberately no message-content search: `agent_message.content` is
encrypted at rest, so the database cannot match against it. Filtering is on the
thread identity only.

#### Get Conversation

```
GET /api/admin/v1/agent/conversations/{id}
```

Required Permission: `support_agent::view`

Returns one `AdminAgentConversationInfo`, with the same counters the listing
carries.

#### List Conversation Messages

```
GET /api/admin/v1/agent/conversations/{id}/messages
```

Required Permission: `support_agent::view`

Query Parameters: `limit` (default 50, max 100), `offset`.

Returns a paginated list of `AdminAgentMessageInfo`, **oldest first** — a
transcript is read as a conversation, and the newest-first ordering used
elsewhere would show every page backwards.

Content is decrypted in the response. A tool-using turn is stored the way the
model produced it: one `assistant` row carrying `tool_calls` (and usually no
prose), followed by one `tool` row per result. An unknown `{id}` is a `404`
rather than an empty page, which would read as "this customer never wrote in".

#### Update Conversation Memory

```
PATCH /api/admin/v1/agent/conversations/{id}
```

Required Permission: `support_agent::update`

Body:

```json
{
  "summary": null,
  // Optional - replace the running summary (string), clear it (null), or omit
  "compacted_upto": 0
  // Optional - move the compaction watermark, or omit to leave it
}
```

Omitting a field leaves it alone, so the summary can be rewritten without
touching the watermark and vice versa. No message rows are modified.

**Clearing `summary` alone is the safe reset.** The agent forgets what it
believed about the customer, and the next prompt is still bounded by the
messages above the watermark.

**Setting `compacted_upto` to `0` makes the next turn replay the entire
transcript**, which on a long thread is slow and expensive. Do it only to force
a re-summarisation from scratch.

`compacted_upto` may not exceed the highest message id in the conversation
(`400`). A watermark past the end of the log would suppress every message
appended afterwards, leaving the agent permanently blind to that thread.

Unlike the compaction the agent performs itself, this endpoint allows the
watermark to move **backwards** — that is the point of an admin reset.

## Error Responses

All error responses follow the format:

```json
{
  "error": string
  // Error message
}
```

Common HTTP status codes:

- `400` - Bad Request (invalid input / validation errors)
- `401` - Unauthorized (invalid or missing authentication)
- `403` - Forbidden (insufficient permissions; also protected/system resources)
- `404` - Not Found (missing resource, or a nested resource that doesn't belong to the parent in the path, e.g. a payment/history entry that isn't for the given VM)
- `409` - Conflict (the resource's current state conflicts with the request, e.g. acting on an already-deleted VM or an already-completed payment)
- `500` - Internal Server Error

## Pagination

Endpoints that return lists support pagination through the following query parameters:

- `limit` - Number of items to return (default varies by endpoint)
- `offset` - Number of items to skip (default: 0)

Example:

```
GET /api/admin/v1/users?limit=10&offset=20
```

## Search and Filtering

Some endpoints support additional query parameters for search and filtering:

- `search` - Search by user pubkey (hex format) for user endpoints
- `user_id` - Filter VMs by user ID
- `host_id` - Filter VMs by host ID
- Additional filters may be available for specific endpoints

Example:

```
GET /api/admin/v1/vms?user_id=123&limit=10
```

## Available Permissions

The RBAC system uses the following permission format: `resource::action`

### Resources:

- `users` - User management
- `virtual_machines` - VM management
- `hosts` - Host/server management
- `payments` - Payment and billing management
- `analytics` - Analytics and reporting
- `system` - System configuration
- `roles` - Role and permission management
- `audit` - Audit log access
- `access_policy` - Access policy management
- `company` - Company/organization management
- `ip_range` - IP address range management
- `router` - Network router configuration
- `dns_server` - DNS provider configuration
- `vm_custom_pricing` - Custom VM pricing models
- `host_region` - Host region configuration
- `vm_os_image` - VM operating system images
- `vm_payment` - VM-specific payment management
- `vm_template` - VM template management
- `subscriptions` - Subscription management
- `subscription_line_items` - Subscription line item management
- `subscription_payments` - Subscription payment management
- `payment_method_config` - Payment method configuration management
- `referral` - Referral program management
- `app` - Managed app catalog + cluster management
- `marketplace_node` - Marketplace node lifecycle (approve, suspend, drain, trust tier)
- `marketplace_operator` - Marketplace operator revenue share and payout configuration
- `support_agent` - Support-agent transcripts and the agent's memory of a customer
- `discount` - Discount campaigns: codes, their rules and redemption reporting
- `account_credit` - Customer account credit balances: read the balance and ledger, and adjust them

### Actions:

- `create` - Create new resources
- `view` - Read/view resources
- `update` - Modify existing resources
- `delete` - Delete resources
- `bulk_update` - Fleet-wide mutation across many resources at once (e.g. `virtual_machines::bulk_update` for extend-all); granted separately from `update`

### Example Permissions:

- `users::view` - View user information
- `users::update` - Modify user accounts
- `virtual_machines::view` - View VM information
- `virtual_machines::delete` - Delete VMs
- `roles::create` - Create new roles
- `host_region::view` - View host regions
- `vm_template::create` - Create VM templates
- `ip_range::update` - Modify IP address ranges
- `vm_custom_pricing::delete` - Remove custom pricing models
- `company::view` - View company information
- `subscriptions::view` - View subscriptions
- `subscriptions::create` - Create new subscriptions
- `subscription_line_items::update` - Modify subscription line items
- `subscription_payments::view` - View subscription payments
- `payment_method_config::view` - View payment method configurations
- `payment_method_config::create` - Create payment method configurations

## Response Models

### AdminRefundAmountInfo

```json
{
  "amount": number,
  // Refund amount in smallest currency units (cents for fiat, milli-sats for BTC)
  "currency": "string",
  // Currency code (USD, EUR, BTC, etc.)
  "rate": number,
  // Exchange rate used for calculation
  "expires": "string",
  // VM expiry date (ISO 8601)
  "seconds_remaining": number
  // Seconds until VM expires
}
```

### AdminUserInfo

```json
{
  "id": number,
  "pubkey": "string (hex)",
  "created": "string (ISO 8601)",
  "email": "string | null",
  "contact_nip17": boolean,
  "contact_email": boolean,
  "country_code": "string | null",
  "billing_name": "string | null",
  "billing_address_1": "string | null",
  "billing_address_2": "string | null",
  "billing_city": "string | null",
  "billing_state": "string | null",
  "billing_postcode": "string | null",
  "billing_tax_id": "string | null",
  "geo_country_code": "string | null",
  // ISO 3166-1 alpha-3 country resolved from the client IP (independent VAT place-of-supply evidence)
  "geo_ip": "string | null",
  // Last client IP geolocation was resolved from
  "geo_updated": "string (ISO 8601) | null",
  // When the geolocation was last resolved (auto-updated on admin edit)
  "vm_count": number,
  "last_login": "string (ISO 8601) | null",
  "is_admin": boolean,
  "email_verified": boolean,
  // Whether the user's email address has been verified
  "has_nwc": boolean
  // Whether the user has a Nostr Wallet Connect connection string configured
}
```

### AdminVmInfo

```json
{
  "id": number,
  // VM ID
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601) | null",
  // null for VMs not yet paid
  "mac_address": "string",
  "image_id": number,
  // OS image ID for linking
  "image_name": "string",
  // OS distribution, version and flavor (e.g., "Ubuntu 22.04 Server")
  "template_id": number,
  // Template ID for linking (standard templates)
  "template_name": "string",
  // Template name - shows "Custom - {pricing_name}" for custom templates
  "custom_template_id": number
  |
  null,
  // Custom template ID if using custom template
  "is_standard_template": boolean,
  // True for standard templates, false for custom templates
  "ssh_key_id": number,
  // SSH key ID for linking
  "ssh_key_name": "string",
  // Simplified: SSH key name only
  "ip_addresses": [
    // Array of IP address objects with IDs for linking
    {
      "id": number,
      // IP assignment ID for linking
      "ip": "string",
      // IP address
      "range_id": number
      // IP range ID for linking to range details
    }
  ],
  "running_state": {
    // Full VM running state with metrics (null if unavailable)
    "timestamp": number,
    // Unix timestamp of when state was collected
    "state": "running",
    // VmRunningStates enum: "unknown", "running", "stopped", "creating"
    "cpu_usage": number,
    // Current CPU usage percentage (0.0-100.0)
    "mem_usage": number,
    // Current memory usage percentage (0.0-100.0)
    "uptime": number,
    // VM uptime in seconds
    "net_in": number,
    // Network bytes received
    "net_out": number,
    // Network bytes transmitted
    "disk_write": number,
    // Disk bytes written
    "disk_read": number
    // Disk bytes read
  }
  |
  null,
  "auto_renewal_enabled": boolean,
  // Whether automatic renewal via NWC is enabled
  "cpu": number,
  // Number of CPU cores allocated
  "cpu_mfg": "string | null",
  // CPU manufacturer (e.g. "intel", "amd", "apple") - omitted if unknown
  "cpu_arch": "string | null",
  // CPU architecture (e.g. "x86_64", "arm64") - omitted if unknown
  "cpu_features": ["string"],
  // CPU features (e.g. ["AVX2", "AES", "VMX"]) - omitted if empty
  "memory": number,
  // Memory in bytes allocated
  "disk_size": number,
  // Disk size in bytes
  "disk_type": "ssd",
  // DiskType enum: "hdd" or "ssd"
  "disk_interface": "pcie",
  // DiskInterface enum: "sata", "scsi", or "pcie"
  "host_id": number,
  "user_id": number,
  "user_pubkey": "string (hex)",
  "user_email": "string | null",
  "host_name": "string",
  "region_id": number,
  "region_name": "string",
  "deleted": boolean,
  "disabled": boolean,
  // Whether the VM has been administratively disabled
  "ref_code": "string | null",
  "subscription": {
    // Full AdminSubscriptionInfo — present when the VM has a linked subscription
    "id": number,
    "name": "string",
    "is_active": boolean,
    "auto_renewal_enabled": boolean,
    "interval_amount": number,
    "interval_type": "hour" | "day" | "month" | "year",
    "currency": "string",
    "payment_count": number,
    "line_items": [
      {
        "id": number,
        "name": "string",
        "description": "string | null",
        "amount": number,
        // recurring cost in cents/millisats
        "setup_amount": number
        // one-time setup fee in cents/millisats
      }
    ]
  }
  | null
  // null/omitted when no subscription is linked
}
```

### AdminRoleInfo

```json
{
  "id": number,
  "name": "string",
  "description": "string | null",
  "is_system_role": boolean,
  "permissions": [
    "string"
  ],
  "user_count": number,
  "created_at": "string (ISO 8601)",
  "updated_at": "string (ISO 8601)"
}
```

### UserRoleInfo

```json
{
  "role": {
    "id": number,
    "name": "string",
    "description": "string | null",
    "is_system_role": boolean,
    "permissions": [
      "string"
    ],
    "user_count": number,
    "created_at": "string (ISO 8601)",
    "updated_at": "string (ISO 8601)"
  },
  "assigned_by": "number | null",
  "assigned_at": "string (ISO 8601)",
  "expires_at": "string (ISO 8601) | null"
}
```

### AdminHostInfo

```json
{
  "id": number,
  "name": "string",
  "kind": "proxmox",
  // VmHostKind enum: "proxmox", "libvirt"
  "region": {
    "id": number,
    "name": "string",
    "enabled": boolean
  },
  "ip": "string",
  "cpu": number,
  "cpu_mfg": "string | null",
  // CPU manufacturer (e.g. "intel", "amd", "apple") - omitted if unknown
  "cpu_arch": "string | null",
  // CPU architecture (e.g. "x86_64", "arm64") - omitted if unknown
  "cpu_features": ["string"],
  // CPU features (e.g. ["AVX2", "AES", "VMX"]) - omitted if empty
  "memory": number,
  "enabled": boolean,
  "load_cpu": number,
  "load_memory": number,
  "load_disk": number,
  "vlan_id": "number | null",
  "mtu": "number | null",
  // MTU setting for network configuration (null if not set)
  "disks": [
    {
      "id": number,
      "name": "string",
      "size": number,
      "kind": "ssd",
      // DiskType enum: "hdd", "ssd"
      "interface": "pcie",
      // DiskInterface enum: "sata", "scsi", "pcie"
      "enabled": boolean,
      "usage": "number | null",
      // Bytes consumed by VM disks placed on this disk (null if capacity was not calculated)
      "load": "number | null"
      // Usage as a fraction of the load-adjusted disk size, 0.0-1.0 (null if capacity was not calculated)
    }
  ],
  "calculated_load": {
    "overall_load": number,
    // Overall load percentage (0.0-1.0)
    "cpu_load": number,
    // CPU load percentage (0.0-1.0)
    "memory_load": number,
    // Memory load percentage (0.0-1.0)
    "disk_load": number,
    // Disk load percentage (0.0-1.0)
    "available_cpu": number,
    // Available CPU cores
    "available_memory": number,
    // Available memory in bytes
    "active_vms": number
    // Number of active VMs on this host
  },
  "ssh_user": "string | null",
  // SSH username for host utilities (null if not configured)
  "ssh_key_configured": boolean
  // Whether SSH key is configured (key itself is not exposed)
}
```

### AdminRegionInfo

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean,
  "company_id": number,
  // Company that owns this region
  "host_count": number,
  "total_vms": number,
  // Count of active (non-deleted) VMs only
  "total_cpu_cores": number,
  "total_memory_bytes": number,
  // Total memory in bytes (not GB)
  "total_ip_assignments": number,
  // IP assignments from active VMs only
  "ipv4_assignments": number,
  // IP assignments from active VMs whose range is an IPv4 CIDR
  "ipv4_available": number,
  // Unassigned usable IPv4 addresses across the region's enabled IP ranges.
  // Disabled ranges are excluded (they cannot be allocated from), as are the
  // gateway and, unless the range is use_full_range, the network/broadcast addresses
  "ipv6_assignments": number
  // IP assignments from active VMs whose range is an IPv6 CIDR. There is no
  // matching "available" figure: IPv6 range capacity is effectively unbounded
}
```

### RegionDeleteResponse

```json
{
  "success": boolean,
  "message": "string"
}
```

### AdminHostDisk

```json
{
  "id": number,
  "name": "string",
  "size": number,
  "kind": "string",
  "interface": "string",
  "enabled": boolean,
  "usage": "number | null",
  // Bytes consumed by VM disks placed on this disk. Populated on host list/get
  // responses; null on the disk CRUD endpoints, which do no capacity calculation
  "load": "number | null"
  // Usage as a fraction of the load-adjusted disk size, 0.0-1.0 (null as above)
}
```

### AdminVmHistoryInfo

```json
{
  "id": number,
  "vm_id": number,
  "action_type": "started",
  // AdminVmHistoryActionType enum: "created", "started", "stopped", etc.
  "timestamp": "string (ISO 8601)",
  // When this action occurred
  "initiated_by_user": number
  |
  null,
  // User ID who initiated this action (if applicable)
  "initiated_by_user_pubkey": "string | null",
  // Hex-encoded pubkey of initiating user
  "initiated_by_user_email": "string | null",
  // Email of initiating user
  "description": "string | null"
  // Human-readable description of the action
}
```

### AdminVmPaymentInfo

```json
{
  "id": "string",
  // Hex-encoded payment ID
  "vm_id": number,
  "created": "string (ISO 8601)",
  // When payment was created
  "expires": "string (ISO 8601)",
  // When payment expires
  "amount": number,
  // Amount in smallest currency unit (satoshis, cents)
  "tax": number,
  // Tax amount in smallest currency unit
  "processing_fee": number,
  // Processing fee in smallest currency unit
  "currency": "string",
  // Currency code (e.g., "EUR", "USD", "BTC")
  "company_base_currency": "string",
  // Base currency of the company that owns this VM (e.g., "EUR")
  "payment_method": "lightning",
  // AdminPaymentMethod enum: "lightning", "revolut", "paypal", "stripe", "onchain", "fixedfloat", "scruple"
  "external_id": "string | null",
  // External payment provider ID
  "is_paid": boolean,
  // Whether payment has been completed
  "paid_at": "string (ISO 8601) | null",
  // When payment was completed (null if unpaid)
  "rate": number,
  // Exchange rate to company_base_currency
  "discount": AdminPaymentDiscountInfo,
  // The discount applied to this payment; omitted when there was none.
  // `amount` is already net of it.
  "swap": AdminSwapInfo
  // The swap order behind a `fixedfloat` payment; omitted for every other method.
}
```

### AdminSwapInfo

```json
{
  "coin": "string",
  // XMR, LTC, ETH or USDTTRC
  "order_id": "string",
  // FixedFloat order id, as shown on ff.io/order/{order_id}
  "deposit_address": "string",
  // Where the customer sends `coin`
  "deposit_amount": "string",
  // Amount of `coin` the customer must send
  "receive_address": "string"
  // Our on-chain address FixedFloat pays the Bitcoin to
}
```

### AdminPaymentDiscountInfo

```json
{
  "discount_id": number,
  "code": "string | null",
  // The code the customer entered; null for a code-less (automatic) discount
  "amount_off": number,
  // What was taken off, in minor units of `currency` (cents/millisats)
  "currency": "string",
  "settled": boolean
  // False while the discounted invoice is unpaid
}
```

### AdminSubscriptionInfo

```json
{
  "id": number,
  "user_id": number,
  "name": "string",
  "description": "string | null",
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601) | null",
  "is_active": boolean,
  "is_setup": boolean,
  // Whether the subscription has been fully set up (resources allocated)
  "currency": "string",
  // "USD", "EUR", "BTC", "GBP", "CAD", "CHF", "AUD", "JPY"
  "interval_amount": number,
  // Billing cycle multiplier (e.g., 1, 3, 12)
  "interval_type": "day"
  |
  "month"
  |
  "year",
  "setup_fee": number,
  // One-time setup fee in cents/millisats
  "auto_renewal_enabled": boolean,
  "external_id": "string | null",
  // External payment processor ID (Stripe, PayPal, etc.)
  "line_items": [
    // All services included in this subscription
    {
      "id": number,
      "subscription_id": number,
      "name": "string",
      "description": "string | null",
      "amount": number,
      // Recurring cost per billing cycle in cents/millisats
      "setup_amount": number,
      // One-time setup fee in cents/millisats
      "configuration": object
      // Service-specific JSON configuration
    }
  ],
  "payment_count": number
  // Total number of payments for this subscription
}
```

### AdminSubscriptionLineItemInfo

```json
{
  "id": number,
  "subscription_id": number,
  "name": "string",
  "description": "string | null",
  "amount": number,
  // Recurring cost per billing cycle in cents/millisats
  "setup_amount": number,
  // One-time setup fee in cents/millisats
  "configuration": object
  |
  null
  // Service-specific JSON configuration
}
```

### AdminSubscriptionPaymentInfo

```json
{
  "id": "string",
  // Hex-encoded payment ID
  "subscription_id": number,
  "user_id": number,
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601) | null",
  "amount": number,
  // Total amount in cents/millisats
  "currency": "string",
  // "USD", "EUR", "BTC", etc.
  "company_base_currency": "string",
  // Base currency of the company that owns the subscription (e.g., "EUR")
  "payment_method": "lightning"
  |
  "revolut"
  |
  "paypal"
  |
  "stripe",
  "payment_type": "purchase"
  |
  "renewal"
  |
  "upgrade",
  // SubscriptionPaymentType enum
  "external_id": "string | null",
  // External payment processor ID
  "is_paid": boolean,
  "paid_at": "string (ISO 8601) | null",
  // When payment was completed (null if unpaid)
  "rate": number,
  // Exchange rate to company_base_currency
  "time_value": number
  |
  null,
  // Seconds added to expiry when this payment is completed (omitted if not applicable)
  "metadata": object
  |
  null,
  // Service-specific JSON metadata (omitted if none)
  "tax": number,
  // Tax amount in cents/millisats
  "processing_fee": number,
  // Processing fee in cents/millisats
  "discount": AdminPaymentDiscountInfo,
  // The discount applied to this payment; omitted when there was none.
  // `amount` is already net of it.
  "swap": AdminSwapInfo
  // The swap order behind a `fixedfloat` payment; omitted for every other method.
}
```

### AdminVmOsImageInfo

```json
{
  "id": number,
  "distribution": "debian",
  // ApiOsDistribution enum: "ubuntu", "debian", "centos", "fedora", "freebsd", "opensuse", "archlinux", "redhatenterprise", "almalinux", "rockylinux", "alpine", "nixos", "openbsd", "netbsd", "gentoo", "voidlinux"
  "flavour": "string",
  "version": "string",
  "enabled": boolean,
  "release_date": "string (ISO 8601)",
  "url": "string",
  "default_username": "string | null",
  "active_vm_count": number,
  // Number of active (non-deleted) VMs using this image
  "sha2": "string | null",
  // SHA-256 checksum of the image file (omitted if not set)
  "sha2_url": "string | null",
  // URL to a file containing the SHA-256 checksum (omitted if not set)
  "encrypted": boolean
  // The image encrypts its root disk and prompts for a passphrase on the serial console
}
```

### AdminVmTemplateInfo

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean,
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601) | null",
  "cpu": number,
  "cpu_mfg": "string | null",
  // CPU manufacturer (e.g. "intel", "amd", "apple") - omitted if unknown
  "cpu_arch": "string | null",
  // CPU architecture (e.g. "x86_64", "arm64") - omitted if unknown
  "cpu_features": ["string"],
  // CPU features (e.g. ["AVX2", "AES", "VMX"]) - omitted if empty
  "memory": number,
  "disk_size": number,
  "disk_type": "ssd",
  // DiskType enum: "hdd" or "ssd"
  "disk_interface": "pcie",
  // DiskInterface enum: "sata", "scsi", or "pcie"
  "cost_plan_id": number,
  "region_id": number,
  "ip4_count": number,
  "ip6_count": number,
  "region_name": "string | null",
  // Populated with region name
  "cost_plan_name": "string | null",
  // Populated with cost plan name
  "active_vm_count": number,
  // Number of active (non-deleted) VMs using this template
  "disk_iops_read": number | null,
  // Maximum disk read IOPS — omitted if uncapped
  "disk_iops_write": number | null,
  // Maximum disk write IOPS — omitted if uncapped
  "disk_mbps_read": number | null,
  // Maximum disk read throughput in MB/s — omitted if uncapped
  "disk_mbps_write": number | null,
  // Maximum disk write throughput in MB/s — omitted if uncapped
  "network_mbps": number | null,
  // Maximum network bandwidth in Mbit/s — omitted if uncapped
  "cpu_limit": number | null,
  // Maximum CPU usage as a fraction of allocated cores (e.g. 0.5 = 50%) — omitted if uncapped
  "transfer_gb": number | null
  // Monthly outbound transfer allowance in GB — omitted if unmetered
}
```

### AdminCustomPricingInfo

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean,
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601) | null",
  "region_id": number,
  "region_name": "string | null",
  // Populated with region name
  "currency": "string",
  // e.g., "USD", "EUR", "BTC"
  "cpu_mfg": "string | null",
  // CPU manufacturer (e.g. "intel", "amd", "apple") - omitted if unknown
  "cpu_arch": "string | null",
  // CPU architecture (e.g. "x86_64", "arm64") - omitted if unknown
  "cpu_features": ["string"],
  // CPU features (e.g. ["AVX2", "AES", "VMX"]) - omitted if empty
  "cpu_cost": number,
  // Cost per CPU core per month
  "memory_cost": number,
  // Cost per GB RAM per month
  "ip4_cost": number,
  // Cost per IPv4 address per month
  "ip6_cost": number,
  // Cost per IPv6 address per month
  "min_cpu": number,
  // Minimum CPU cores allowed
  "max_cpu": number,
  // Maximum CPU cores allowed
  "min_memory": number,
  // Minimum memory in bytes
  "max_memory": number,
  // Maximum memory in bytes
  "min_ip4": number,
  // optional - Minimum IPv4 addresses selectable, default 1
  "max_ip4": number,
  // optional - Maximum IPv4 addresses selectable, default 1
  "min_ip6": number,
  // optional - Minimum IPv6 addresses selectable, default 1
  "max_ip6": number,
  // optional - Maximum IPv6 addresses selectable, default 1
  "disk_iops_read": number,
  // Maximum disk read IOPS - omitted when uncapped
  "disk_iops_write": number,
  // Maximum disk write IOPS - omitted when uncapped
  "disk_mbps_read": number,
  // Maximum disk read throughput in MB/s - omitted when uncapped
  "disk_mbps_write": number,
  // Maximum disk write throughput in MB/s - omitted when uncapped
  "network_mbps": number,
  // Maximum network bandwidth in Mbit/s - omitted when uncapped
  "cpu_limit": number,
  // Maximum CPU usage as a fraction of allocated cores e.g. 0.5 = 50% - omitted when uncapped
  "transfer_gb": number,
  // Monthly outbound transfer allowance in GB - omitted when unmetered
  "min_transfer_gb": number,
  "max_transfer_gb": number,
  "transfer_cost_per_tb": number,
  "min_network_mbps": number,
  "max_network_mbps": number,
  "network_cost_per_gbps": number,
  "interval_amount": number,
  "interval_type": "hour" | "day" | "month" | "year",
  // Billing interval; every rate is the price for one interval
  "rate_scale": number,
  // Rates and disk costs are in 1/rate_scale of the smallest currency unit
  "disk_pricing": [
    // Array of disk pricing configurations
    {
      "id": number,
      "kind": "ssd",
      // DiskType enum: "hdd" or "ssd"
      "interface": "pcie",
      // DiskInterface enum: "sata", "scsi", or "pcie"
      "cost": number,
      // Cost per GB per month
      "min_disk_size": number,
      // Minimum disk size in bytes for this type/interface
      "max_disk_size": number
      // Maximum disk size in bytes for this type/interface
    }
  ],
  "template_count": number
  // Number of custom templates using this pricing
}
```

### AdminCustomTemplateInfo

```json
{
  "id": number,
  "cpu": number,
  // Number of CPU cores
  "memory": number,
  // Memory in bytes
  "disk_size": number,
  // Disk size in bytes
  "disk_type": "ssd",
  // Enum: "hdd" or "ssd"
  "disk_interface": "pcie",
  // Enum: "sata", "scsi", or "pcie"
  "pricing_id": number,
  "pricing_name": "string | null",
  // Populated with pricing model name
  "region_id": number,
  // From associated pricing model
  "region_name": "string | null",
  // From associated pricing model
  "currency": "string",
  // From associated pricing model
  "calculated_cost": {
    // Calculated monthly cost breakdown
    "cpu_cost": number,
    "memory_cost": number,
    "disk_cost": number,
    "ip4_cost": number,
    // Based on default 1 IPv4
    "ip6_cost": number,
    // Based on default 1 IPv6
    "total_monthly_cost": number
  },
  "vm_count": number
  // Number of VMs using this template
}
```

### AdminAgentConversationInfo

```json
{
  "id": number,
  "conversation_key": "string",
  // Namespaced sender identity: user:<id> | email:<addr> | pubkey:<hex> | nostr:<hex>
  "kind": "string",
  // The namespace part: user | email | pubkey | nostr | unknown.
  // `nostr` is the publicly readable class; the rest are private
  "user_id": "number | null",
  // Resolved account, when the sender matched one. A thread can start
  // anonymous and become linked later
  "summary": "string | null",
  // The agent's running memory of everything at or below `compacted_upto`.
  // Model-written text about the customer, not a customer message
  "compacted_upto": number,
  // Highest message id folded into `summary`; 0 when nothing is compacted.
  // Messages above it are replayed to the model verbatim
  "message_count": number,
  // Total messages, ignoring the watermark
  "last_message_at": "string (ISO 8601) | null",
  // null for a thread that has never carried a message
  "created": "string (ISO 8601)",
  "updated": "string (ISO 8601)"
  // Touched on every append and every compaction
}
```

### AdminAgentMessageInfo

```json
{
  "id": number,
  "conversation_id": number,
  "role": "string",
  // user | assistant | tool
  "channel": "string",
  // email | nostr | webchat. Per message, because one private thread
  // legitimately mixes channels
  "content": "string | null",
  // Decrypted message text. null for an assistant turn that only requested
  // tool calls, which is distinct from an empty reply
  "tool_calls": "array | null",
  // [{id, name, arguments}] for an assistant turn that requested tools
  "tool_call_id": "string | null",
  // For a `tool` row, the tool_calls[].id it answers
  "compacted": boolean,
  // Whether this message is at or below the watermark — i.e. the agent no
  // longer replays it and sees the summary in its place
  "created": "string (ISO 8601)"
}
```

### AdminCompanyInfo

```json
{
  "id": number,
  "created": "string (ISO 8601)",
  "name": "string",
  "address_1": "string | null",
  "address_2": "string | null",
  "city": "string | null",
  "state": "string | null",
  "country_code": "string | null",
  "tax_id": "string | null",
  "base_currency": "string",
  // Company's base currency (EUR, USD, GBP, CAD, CHF, AUD, JPY, BTC)
  "postcode": "string | null",
  "phone": "string | null",
  "email": "string | null",
  "region_count": number
  // Number of regions assigned to this company
}
```

### AdminIpRangeInfo

```json
{
  "id": number,
  "cidr": "string",
  // CIDR notation (e.g., "192.168.1.0/24")
  "gateway": "string",
  // Gateway IP address
  "enabled": boolean,
  "region_id": number,
  "region_name": "string | null",
  // Populated with region name
  "reverse_zone_id": "string | null",
  // DNS reverse zone ID
  "access_policy_id": "number | null",
  "access_policy_name": "string | null",
  // Populated with access policy name
  "allocation_mode": "sequential",
  // IpRangeAllocationMode enum: "random", "sequential", or "slaac_eui64"
  "use_full_range": boolean,
  // Whether to use first and last IPs in range
  "assignment_count": number,
  // Number of active IP assignments in this range
  "available_ips": "number | null"
  // Number of available IPs (IPv4 only, null for IPv6)
}
```

### AdminAccessPolicyInfo

```json
{
  "id": number,
  "name": "string",
  "kind": "static_arp",
  // NetworkAccessPolicyKind enum: "static_arp" 
  "router_id": "number | null",
  // Router ID for policy application
  "interface": "string | null"
  // Interface name for policy application
}
```

### AdminAccessPolicyDetail

```json
{
  "id": number,
  "name": "string",
  "kind": "static_arp",
  // NetworkAccessPolicyKind enum: "static_arp"
  "router_id": "number | null",
  // Router ID for policy application
  "router_name": "string | null",
  // Populated with router name
  "interface": "string | null",
  // Interface name for policy application
  "ip_range_count": number
  // Number of IP ranges using this policy
}
```

### AdminRouterInfo

Embedded summary returned when a router is referenced inside another object (e.g. inside `AdminAccessPolicyDetail`).

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean,
  "kind": "mikrotik",
  // RouterKind enum: "mikrotik" or "ovh_additional_ip"
  "url": "string"
  // Router API URL
}
```

### AdminRouterDetail

Full detail returned by `GET /api/admin/v1/routers/{id}`.

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean,
  "kind": "ovh_additional_ip",
  // RouterKind enum: "mikrotik" or "ovh_additional_ip"
  "url": "string",
  // Router API URL
  "access_policy_count": number
  // Number of access policies using this router
}
```

### CustomPricingCalculation

```json
{
  "currency": "string",
  "cpu_cost": number,
  // Cost for specified CPU cores
  "memory_cost": number,
  // Cost for specified memory
  "disk_cost": number,
  // Cost for specified disk size
  "ip4_cost": number,
  // Cost for specified IPv4 addresses
  "ip6_cost": number,
  // Cost for specified IPv6 addresses
  "total_monthly_cost": number,
  // Sum of all costs
  "configuration": {
    // Echo of input configuration
    "cpu": number,
    "memory": number,
    "disk_size": number,
    "disk_type": "string",
    "disk_interface": "string",
    "ip4_count": number,
    "ip6_count": number
  }
}
```

### AdminCostPlanInfo

```json
{
  "id": number,
  "name": "string",
  "created": "string (ISO 8601)",
  "amount": number,
  // Cost amount
  "currency": "string",
  // Currency code (e.g., "USD", "EUR")
  "interval_amount": number,
  // Billing interval count
  "interval_type": "day"
  |
  "month"
  |
  "year",
  // Billing interval type
  "template_count": number
  // Number of VM templates using this cost plan
}
```

### ReferralReport

```json
{
  "vm_id": number,
  "ref_code": "string",
  "created": "string (ISO 8601)",
  "amount": number,
  "currency": "string",
  "rate": number,
  "base_currency": "string"
}
```

### ReferralTimeSeriesReport

```json
{
  "start_date": "string",
  "end_date": "string",
  "referrals": [
    "ReferralReport"
  ]
}
```

### TimeSeriesPayment

```json
{
  "id": "string",
  // Hex-encoded payment ID
  "vm_id": number,
  "created": "string (ISO 8601)",
  "expires": "string (ISO 8601)",
  "amount": number,
  // Amount in smallest currency unit
  "currency": "string",
  "payment_method": "string",
  "external_id": "string | null",
  "is_paid": boolean,
  "rate": number,
  // Exchange rate to company's base currency
  "time_value": number,
  // Seconds this payment adds to VM expiry
  "tax": number,
  // Tax amount in smallest currency unit
  "company_id": number,
  "company_name": "string",
  "company_base_currency": "string"
}
```

### TimeSeriesReport

```json
{
  "start_date": "string",
  "end_date": "string",
  "payments": [
    "TimeSeriesPayment"
  ]
}
```

### AdminVmIpAddress

```json
{
  "id": number,
  // IP assignment ID for linking
  "ip": "string",
  // IP address
  "range_id": number
  // IP range ID for linking to range details
}
```

### CalculatedHostLoad

```json
{
  "overall_load": number,
  // Overall load percentage (0.0-1.0)
  "cpu_load": number,
  // CPU load percentage (0.0-1.0)
  "memory_load": number,
  // Memory load percentage (0.0-1.0)
  "disk_load": number,
  // Disk load percentage (0.0-1.0)
  "available_cpu": number,
  // Available CPU cores
  "available_memory": number,
  // Available memory in bytes
  "active_vms": number
  // Number of active VMs on this host
}
```

### AdminHostRegion

```json
{
  "id": number,
  "name": "string",
  "enabled": boolean
}
```

### AdminCustomPricingDisk

```json
{
  "id": number,
  "kind": "ssd",
  // DiskType enum: "hdd" or "ssd"
  "interface": "pcie",
  // DiskInterface enum: "sata", "scsi", or "pcie"
  "cost": number,
  "min_disk_size": number,
  // Minimum disk size in bytes for this type/interface
  "max_disk_size": number
  // Maximum disk size in bytes for this type/interface
}
```

### AdminVmIpAssignmentInfo

```json
{
  "id": number,
  // Assignment ID
  "vm_id": number,
  // VM ID this IP is assigned to
  "ip_range_id": number,
  // IP range ID this IP belongs to
  "region_id": number,
  // Region ID containing the IP range
  "user_id": number,
  // User ID who owns the VM
  "ip": "string",
  // The assigned IP address (IPv4 or IPv6)
  "deleted": boolean,
  // Whether this assignment is soft-deleted
  "arp_ref": "string | null",
  // External ARP reference ID
  "dns_forward": "string | null",
  // Forward DNS FQDN
  "dns_forward_ref": "string | null",
  // External reference for forward DNS entry
  "dns_reverse": "string | null",
  // Reverse DNS FQDN
  "dns_reverse_ref": "string | null",
  // External reference for reverse DNS entry
  "ip_range_cidr": "string | null",
  // CIDR notation of the IP range
  "region_name": "string | null"
  // Name of the region containing the IP range
}
```

### CustomPricingCalculation

```json
{
  "currency": "string",
  "cpu_cost": number,
  // Cost for specified CPU cores
  "memory_cost": number,
  // Cost for specified memory
  "disk_cost": number,
  // Cost for specified disk size
  "ip4_cost": number,
  // Cost for specified IPv4 addresses
  "ip6_cost": number,
  // Cost for specified IPv6 addresses
  "total_monthly_cost": number,
  // Sum of all costs
  "configuration": {
    // Echo of input configuration
    "cpu": number,
    "memory": number,
    "disk_size": number,
    "disk_type": "string",
    "disk_interface": "string",
    "ip4_count": number,
    "ip6_count": number
  }
}
```

---

## IP Space Management

### List IP Spaces

```
GET /api/admin/v1/ip_space
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `is_available`: boolean (optional) - filter by availability
- `registry`: number (optional) - 0=ARIN, 1=RIPE, 2=APNIC, 3=LACNIC, 4=AFRINIC

Required Permission: `ip_space::view`

Response: Paginated list of `AdminAvailableIpSpaceInfo`

### Get IP Space

```
GET /api/admin/v1/ip_space/{id}
```

Required Permission: `ip_space::view`

Response: Single `AdminAvailableIpSpaceInfo`

### Create IP Space

```
POST /api/admin/v1/ip_space
```

Request Body: `CreateAvailableIpSpaceRequest`

Required Permission: `ip_space::create`

Response: Created `AdminAvailableIpSpaceInfo`

### Update IP Space

```
PATCH /api/admin/v1/ip_space/{id}
```

Request Body: `UpdateAvailableIpSpaceRequest`

Required Permission: `ip_space::update`

Response: Updated `AdminAvailableIpSpaceInfo`

### Delete IP Space

```
DELETE /api/admin/v1/ip_space/{id}
```

Required Permission: `ip_space::delete`

Response: Empty success response

Error: `"Cannot delete IP space with active subscriptions. Please cancel subscriptions first."` if active subscriptions
exist

### List IP Space Pricing

```
GET /api/admin/v1/ip_space/{id}/pricing
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0

Required Permission: `ip_space::view`

Response: Paginated list of `AdminIpSpacePricingInfo`

### Get IP Space Pricing

```
GET /api/admin/v1/ip_space/{space_id}/pricing/{pricing_id}
```

Required Permission: `ip_space::view`

Response: Single `AdminIpSpacePricingInfo`

### Create IP Space Pricing

```
POST /api/admin/v1/ip_space/{id}/pricing
```

Request Body: `CreateIpSpacePricingRequest`

Required Permission: `ip_space::create`

Response: Created `AdminIpSpacePricingInfo`

Errors:

- `"Prefix size must be between {min} and {max}"` - prefix_size outside space bounds
- `"Pricing already exists for prefix size /{size}"` - duplicate pricing

### Update IP Space Pricing

```
PATCH /api/admin/v1/ip_space/{space_id}/pricing/{pricing_id}
```

Request Body: `UpdateIpSpacePricingRequest`

Required Permission: `ip_space::update`

Response: Updated `AdminIpSpacePricingInfo`

Errors:

- `"Pricing does not belong to the specified IP space"` - mismatched IDs
- `"Prefix size must be between {min} and {max}"` - prefix_size outside space bounds
- `"Pricing already exists for prefix size /{size}"` - duplicate pricing

### Delete IP Space Pricing

```
DELETE /api/admin/v1/ip_space/{space_id}/pricing/{pricing_id}
```

Required Permission: `ip_space::delete`

Response: Empty success response

### List IP Space Subscriptions

```
GET /api/admin/v1/ip_space/{id}/subscriptions
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `user_id`: number (optional) - filter by user
- `is_active`: boolean (optional) - filter by active status

Required Permission: `subscriptions::view`

Response: Paginated list of `AdminIpRangeSubscriptionInfo`

---

## IP Space Data Types

### AdminAvailableIpSpaceInfo

```json
{
  "id": number,
  "company_id": number,
  // Company that owns this IP space block
  "cidr": "string",
  // e.g., "192.168.0.0/22"
  "min_prefix_size": number,
  // e.g., 24 (smallest allocation /24)
  "max_prefix_size": number,
  // e.g., 22 (largest allocation /22)
  "registry": {
    "value": number,
    // 0=ARIN, 1=RIPE, 2=APNIC, 3=LACNIC, 4=AFRINIC
    "name": "string"
    // "ARIN", "RIPE", etc.
  },
  "external_id": "string | null",
  // RIR allocation ID (e.g., "NET-192-168-0-0-1")
  "is_available": boolean,
  // Whether space is available for allocation
  "is_reserved": boolean,
  // Whether space is reserved for special use
  "metadata": object
  |
  null,
  // JSON metadata (routing requirements, upstream provider, etc.)
  "pricing_count": number
  // Number of pricing tiers configured
}
```

### CreateAvailableIpSpaceRequest

```json
{
  "cidr": "string",
  // CIDR notation (validated)
  "min_prefix_size": number,
  // Must be >= max_prefix_size (larger number = smaller block)
  "max_prefix_size": number,
  // Must be <= min_prefix_size (smaller number = larger block)
  "registry": number,
  // 0=ARIN, 1=RIPE, 2=APNIC, 3=LACNIC, 4=AFRINIC
  "external_id": "string | null",
  // Optional RIR allocation ID
  "is_available": boolean,
  // Optional, default: true
  "is_reserved": boolean,
  // Optional, default: false
  "metadata": object
  |
  null
  // Optional JSON metadata
}
```

### UpdateAvailableIpSpaceRequest

```json
{
  "cidr": "string | null",
  // Optional CIDR update (validated)
  "min_prefix_size": number
  |
  null,
  // Optional, must be >= max_prefix_size
  "max_prefix_size": number
  |
  null,
  // Optional, must be <= min_prefix_size
  "registry": number
  |
  null,
  // Optional registry update
  "external_id": "string | null",
  // Optional, null to clear
  "is_available": boolean
  |
  null,
  // Optional availability update
  "is_reserved": boolean
  |
  null,
  // Optional reserved status update
  "metadata": object
  |
  null
  // Optional, null to clear
}
```

### AdminIpSpacePricingInfo

```json
{
  "id": number,
  "available_ip_space_id": number,
  // Parent IP space ID
  "prefix_size": number,
  // e.g., 24 for /24 subnet
  "price_per_month": number,
  // Monthly recurring price in cents/millisats
  "currency": "string",
  // e.g., "USD", "EUR", "BTC"
  "setup_fee": number,
  // One-time setup fee in cents/millisats
  "cidr": "string | null"
  // Parent CIDR for context (populated by API)
}
```

### CreateIpSpacePricingRequest

```json
{
  "prefix_size": number,
  // Must be within space's min/max bounds
  "price_per_month": number,
  // In cents/millisats (cannot be negative)
  "currency": "string | null",
  // Optional, default: "USD"
  "setup_fee": number
  |
  null
  // Optional, default: 0
}
```

### UpdateIpSpacePricingRequest

```json
{
  "prefix_size": number
  |
  null,
  // Optional, must be within space's min/max bounds
  "price_per_month": number
  |
  null,
  // Optional (cannot be negative)
  "currency": "string | null",
  // Optional currency update
  "setup_fee": number
  |
  null
  // Optional (cannot be negative)
}
```

### AdminIpRangeSubscriptionInfo

```json
{
  "id": number,
  "subscription_line_item_id": number,
  // Links to subscription line item
  "available_ip_space_id": number,
  // IP space this was allocated from
  "cidr": "string",
  // Allocated CIDR e.g., "192.168.1.0/24"
  "is_active": boolean,
  // Whether subscription is active
  "started_at": "string",
  // ISO 8601 datetime
  "ended_at": "string | null",
  // ISO 8601 datetime or null if active
  "metadata": object
  |
  null,
  // JSON metadata (routing info, ASN assignments, etc.)
  "subscription_id": number
  |
  null,
  // Subscription ID (enriched)
  "user_id": number
  |
  null,
  // User ID (enriched)
  "parent_cidr": "string | null"
  // Parent IP space CIDR (enriched)
}
```

---

## Payment Method Configuration Management

Payment method configurations store provider settings for payment processing (Lightning/LND, Revolut, Stripe, PayPal).
This allows payment provider settings to be managed in the database instead of static configuration files.

Each configuration belongs to a specific company, and multiple configurations can exist per company/payment method
combination. This allows keeping disabled legacy configurations that are still referenced by historical payments while
having newer active configurations.

### List Payment Method Configurations

```
GET /api/admin/v1/payment_methods
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `company_id`: number (optional) - filter by company ID

Required Permission: `payment_method_config::view`

Returns paginated list of payment method configurations.

### Get Payment Method Configuration

```
GET /api/admin/v1/payment_methods/{id}
```

Required Permission: `payment_method_config::view`

Returns detailed information about a specific payment method configuration.

### Create Payment Method Configuration

```
POST /api/admin/v1/payment_methods
```

Required Permission: `payment_method_config::create`

Body:

```json
{
  "company_id": number,
  // Required - Company this configuration belongs to
  "name": "string",
  // Required - Display name for the configuration
  "enabled": boolean,
  // Optional - Default: true
  "config": ProviderConfig,
  // Required - Typed provider configuration (see examples below)
  "processing_fee_rate": number
  |
  null,
  // Optional - Fee percentage (e.g., 1.0 for 1%)
  "processing_fee_base": number
  |
  null,
  // Optional - Base fee in smallest currency units (e.g., 20 for €0.20)
  "processing_fee_currency": "string | null",
  // Required if processing_fee_base is set - Currency code (e.g., "EUR")
  "min_amount": number
  |
  null,
  // Optional - Minimum processable amount in smallest currency units (e.g., 100 for €1.00). Payments below this are rejected for this method.
  "min_amount_currency": "string | null"
  // Required if min_amount is set - Currency code (e.g., "EUR")
}
```

**Provider Configuration Examples:**

The `config` field is a tagged union using `"type"` as the discriminator field.

LND (Lightning):

```json
{
  "type": "lnd",
  "url": "https://lnd.example.com:8080",
  "cert_path": "/path/to/tls.cert",
  "macaroon_path": "/path/to/admin.macaroon"
}
```

Revolut:

```json
{
  "type": "revolut",
  "url": "https://api.revolut.com",
  "token": "rev_api_token_here",
  "api_version": "2024-09-01",
  "public_key": "pk_xxx",
  "webhook_secret": "whs_xxx"
}
```

Note: The `webhook_secret` field is automatically populated when the API registers a webhook with Revolut. If you need
to manually set this (e.g., when restoring from backup or migrating), you can provide it during creation or update. If
omitted or set to `null`, the system will automatically register a new webhook and store the secret on startup.

Stripe:

```json
{
  "type": "stripe",
  "secret_key": "sk_live_xxx",
  "publishable_key": "pk_live_xxx",
  "webhook_secret": "whsec_xxx"
}
```

PayPal:

```json
{
  "type": "paypal",
  "client_id": "client_id_here",
  "client_secret": "client_secret_here",
  "mode": "live"
}
```

### Update Payment Method Configuration

```
PATCH /api/admin/v1/payment_methods/{id}
```

Required Permission: `payment_method_config::update`

Body (all fields optional):

```json
{
  "name": "string",
  // Display name (cannot be empty)
  "enabled": boolean,
  // Enable/disable the payment method
  "config": PartialProviderConfig,
  // Partial provider configuration (only include fields to update)
  "processing_fee_rate": number
  |
  null,
  // Fee percentage (null to clear)
  "processing_fee_base": number
  |
  null,
  // Base fee in smallest currency units (e.g., 20 for €0.20, null to clear)
  "processing_fee_currency": "string | null",
  // Currency code (required if base fee is set)
  "min_amount": number
  |
  null,
  // Minimum processable amount in smallest currency units (null to clear)
  "min_amount_currency": "string | null"
  // Currency code (required if min_amount is set)
}
```

**Partial Config Update Examples:**

When updating config, only provide the fields you want to change. Missing fields will retain their existing values.

Update only the `url` for a Revolut config (keeps token, api_version, etc.):

```json
{
  "config": {
    "type": "revolut",
    "url": "https://merchant.revolut.com/api/"
  }
}
```

Update only the `public_key` for a Revolut config:

```json
{
  "config": {
    "type": "revolut",
    "public_key": "pk_new_key_here"
  }
}
```

Update LND macaroon path only:

```json
{
  "config": {
    "type": "lnd",
    "macaroon_path": "/new/path/to/admin.macaroon"
  }
}
```

**Notes:**

- The `type` field is always required in the config to identify the provider type
- You cannot change the provider type during an update (e.g., from `lnd` to `revolut`)
- If `processing_fee_base` is set, `processing_fee_currency` must also be provided
- Sensitive fields (tokens, secrets) that are not provided will remain unchanged

### Delete Payment Method Configuration

```
DELETE /api/admin/v1/payment_methods/{id}
```

Required Permission: `payment_method_config::delete`

Response:

```json
{
  "data": {
    "success": true,
    "message": "Payment method configuration deleted successfully"
  }
}
```

---

## User Payment Methods Management

User payment methods are the **saved payment methods that users register on their own account** for automatic
renewals (Nostr Wallet Connect connections, or Revolut cards saved off-session). This is distinct from the
**Payment Method Configuration** above, which stores the provider/merchant settings.

> **Security:** The underlying provider tokens / NWC connection strings are **never** returned. Responses expose only
> non-sensitive metadata (provider, label, card brand/last4/expiry, default/enabled flags) plus a
> `has_external_customer_id` boolean.

There is no admin *create* endpoint — methods are added by users via the customer API. Admins can list, inspect,
edit (label / default / enable-disable), and delete them.

### List User Payment Methods

```
GET /api/admin/v1/user_payment_methods
```

Query Parameters:

- `limit`: number (optional) - max 100, default 50
- `offset`: number (optional) - default 0
- `user_id`: number (optional) - filter to a single user's saved methods

Required Permission: `user_payment_method::view`

Returns a paginated list of `AdminUserPaymentMethodInfo`.

### Get User Payment Method

```
GET /api/admin/v1/user_payment_methods/{id}
```

Required Permission: `user_payment_method::view`

Returns a single `AdminUserPaymentMethodInfo`.

### Update User Payment Method

```
PATCH /api/admin/v1/user_payment_methods/{id}
```

Required Permission: `user_payment_method::update`

Request body (all fields optional):

```json
{
  "is_default": boolean,
  // set this method as the owning user's default (clears the flag on their other methods)
  "enabled": boolean,
  // enable/disable the method
  "name": string | null
  // set the user-defined label, or null to clear it
}
```

Returns the updated `AdminUserPaymentMethodInfo`.

### Delete User Payment Method

```
DELETE /api/admin/v1/user_payment_methods/{id}
```

Required Permission: `user_payment_method::delete`

### AdminUserPaymentMethodInfo

```json
{
  "id": number,
  "user_id": number,
  "provider": "nwc",
  // payment processor: "nwc" or "revolut"
  "name": "string | null",
  "created": "2026-07-15T00:00:00Z",
  "has_external_customer_id": boolean,
  // whether a provider customer id is on file (the value itself is redacted)
  "card_brand": "string | null",
  "card_last_four": "string | null",
  "exp_month": number | null,
  "exp_year": number | null,
  "is_default": boolean,
  "enabled": boolean
}
```

---

## Payment Method Configuration Data Types

### AdminPaymentMethodConfigInfo

**Note:** For security reasons, sensitive values (tokens, API keys, secrets) are NEVER returned in API responses.
Instead, the config contains boolean indicators showing whether these values are configured.

```json
{
  "id": number,
  "company_id": number,
  // Company this config belongs to
  "payment_method": "lightning",
  // AdminPaymentMethodType: "lightning", "revolut", "paypal", "stripe"
  "name": "string",
  "enabled": boolean,
  "provider_type": "string",
  // Provider implementation type ("lnd", "revolut", "stripe", "paypal")
  "config": SanitizedProviderConfig
  |
  null,
  // Sanitized provider config - secrets replaced with boolean indicators
  "processing_fee_rate": number
  |
  null,
  // Fee percentage (e.g., 1.0 for 1%)
  "processing_fee_base": number
  |
  null,
  // Base fee in smallest currency units (e.g., 20 for €0.20)
  "processing_fee_currency": "string | null",
  // Currency code for base fee
  "min_amount": number
  |
  null,
  // Minimum processable amount in smallest currency units (e.g., 100 for €1.00)
  "min_amount_currency": "string | null",
  // Currency code for the minimum amount
  "supported_currencies": ["string"],
  // Supported currency codes (e.g., ["EUR", "USD"]). Empty array means use defaults.
  "created": "string (ISO 8601)",
  "modified": "string (ISO 8601)"
}
```

### SanitizedProviderConfig

The `config` field of `AdminPaymentMethodConfigInfo` is a tagged union — the `"type"` field identifies the variant. All secret/token values are replaced with boolean `has_*` indicators.

**LND (`"type": "lnd"`)**

```json
{
  "type": "lnd",
  "url": "string",
  // LND gRPC endpoint URL
  "cert_path": "string",
  // Path to the TLS certificate file on the server
  "macaroon_path": "string"
  // Path to the macaroon file on the server
}
```

**Revolut (`"type": "revolut"`)**

```json
{
  "type": "revolut",
  "url": "string",
  // Revolut API base URL
  "api_version": "string",
  // API version string (e.g. "2024-09-01")
  "public_key": "string",
  // Revolut public key used for webhook verification
  "has_token": boolean,
  // Whether the API token is configured
  "has_webhook_secret": boolean
  // Whether the webhook secret is configured
}
```

**Stripe (`"type": "stripe"`)**

```json
{
  "type": "stripe",
  "publishable_key": "string",
  // Stripe publishable key (safe to expose)
  "has_secret_key": boolean,
  // Whether the secret key is configured
  "has_webhook_secret": boolean
  // Whether the webhook signing secret is configured
}
```

**PayPal (`"type": "paypal"`)**

```json
{
  "type": "paypal",
  "client_id": "string",
  // PayPal OAuth client ID (safe to expose)
  "mode": "string",
  // "sandbox" or "live"
  "has_client_secret": boolean
  // Whether the client secret is configured
}
```

### CreatePaymentMethodConfigRequest

```json
{
  "company_id": number,
  // Required - Company to create config for
  "name": "string",
  // Required - Display name
  "enabled": boolean,
  // Optional - Default: true
  "config": ProviderConfig,
  // Required - Typed provider config (with "type" discriminator)
  "processing_fee_rate": number
  |
  null,
  // Optional - Fee percentage (e.g., 1.0 for 1%)
  "processing_fee_base": number
  |
  null,
  // Optional - Base fee in smallest currency units (e.g., 20 for €0.20)
  "processing_fee_currency": "string | null",
  // Required if base fee is set
  "min_amount": number
  |
  null,
  // Optional - Minimum processable amount in smallest currency units (e.g., 100 for €1.00)
  "min_amount_currency": "string | null",
  // Required if min_amount is set
  "supported_currencies": ["string"] | null
  // Optional - Supported currency codes (e.g., ["EUR", "USD"])
}
```

### UpdatePaymentMethodConfigRequest

```json
{
  "name": "string | null",
  // Optional - Display name
  "enabled": boolean
  |
  null,
  // Optional - Enable/disable
  "config": PartialProviderConfig
  |
  null,
  // Optional - Partial provider config (only include fields to update)
  "processing_fee_rate": number
  |
  null,
  // Optional - Fee percentage (null to clear)
  "processing_fee_base": number
  |
  null,
  // Optional - Base fee in smallest currency units (null to clear)
  "processing_fee_currency": "string | null",
  // Optional - Currency (null to clear)
  "supported_currencies": ["string"] | null
  // Optional - Supported currency codes (e.g., ["EUR", "USD"])
}
```

### ProviderConfig (Tagged Union) - For Creation

The `config` field for **creating** a new payment method uses a tagged union format with `"type"` as the discriminator.
All fields except `webhook_secret` are required when creating:

| Type          | Payment Method | Required Fields                                                       |
|---------------|----------------|-----------------------------------------------------------------------|
| `lnd`         | lightning      | `url`, `cert_path`, `macaroon_path`                                   |
| `revolut`     | revolut        | `url`, `token`, `api_version`, `public_key` (webhook_secret optional) |
| `stripe`      | stripe         | `secret_key`, `publishable_key`, `webhook_secret`                     |
| `paypal`      | paypal         | `client_id`, `client_secret`, `mode`                                  |
| `onchain`     | onchain        | `url`, `cert_path`, `macaroon_path` (`address_type`, `account`, `min_confirmations`, `unpaid_purge_grace_hours` optional) |
| `fixedfloat`  | fixedfloat     | `api_key`, `api_secret` (`url`, `refcode`, `afftax` optional)         |
| `scruple`     | scruple        | `url`, `network`, `min_confirmations` (`price_msat`, `quote_secs`, `poll_secs`, `timeout_secs`, `low_addresses` optional) |

### PartialProviderConfig (Tagged Union) - For Updates

The `config` field for **updating** a payment method also uses a tagged union format with `"type"` as the discriminator.
Only the `type` field is required; all other fields are optional and will keep their existing values if not provided:

| Type          | Optional Fields                                               |
|---------------|---------------------------------------------------------------|
| `lnd`         | `url`, `cert_path`, `macaroon_path`                           |
| `revolut`     | `url`, `token`, `api_version`, `public_key`, `webhook_secret` |
| `stripe`      | `secret_key`, `publishable_key`, `webhook_secret`             |
| `paypal`      | `client_id`, `client_secret`, `mode`                          |
| `onchain`     | `url`, `cert_path`, `macaroon_path`, `address_type`, `account` (null clears), `min_confirmations`, `unpaid_purge_grace_hours` |
| `fixedfloat`  | `api_key`, `api_secret`, `url` (null clears), `refcode` (null clears), `afftax` (null clears) |
| `scruple`     | `url`, `network`, `min_confirmations`, `price_msat` (null clears, only while disabled), `quote_secs`, `poll_secs`, `timeout_secs`, `low_addresses` |

### Notes

**Provider Types:**

- `lnd` - Lightning Network Daemon for Lightning payments
- `revolut` - Revolut Business API
- `stripe` - Stripe Payments API
- `paypal` - PayPal REST API
- `scruple` - Scruple (XSL) watched through a scruple-electrum server. `url` is its `http(s)` base URL, `network` is `mainnet`, `testnet` or `devnet`, and `price_msat` is the price of 1 XSL in msat: an operator setting, since there is no market feed. Created disabled; it cannot be enabled without a price. Enabling it for the first time generates a 24 word wallet seed, stored with the database encryption (which must be configured) and never replaced. Each payment gets the next `scruple-hd-v1` receive address. No more than 500 addresses are handed out past the last paid one, so a recovery scan always finds them; the method is hidden when that limit is reached. Back the words up: a lost database without them loses the funds. The server never sends XSL. To spend or refund, recover the words in a Scruple wallet (`scruple wallet recover --gap-limit 1000`, then `scruple wallet rescan`).

  | Endpoint | Permission | |
  |---|---|---|
  | `GET /api/admin/v1/payment_methods/{id}/scruple/status` | `payment_method_config::view` | `available`, `enabled`, `price_msat`, `has_seed`, `addresses_left`, `next_index`, `server` (`version`, `network`, `height`, `node_height`, `synced`) or `error`, and the `refunds` notice |
  | `GET /api/admin/v1/payment_methods/{id}/scruple/addresses` | `payment_method_config::view` | Paginated. Shows each address with its derivation index, who it was given to and the quote |
  | `POST /api/admin/v1/payment_methods/{id}/scruple/seed/backup` | super admin, step up | Returns `mnemonic` (24 words) and `next_index`. Audited |
  | `POST /api/admin/v1/payment_methods/{id}/scruple/seed/restore` | super admin, step up | Body `{mnemonic}`. Refused if a different seed exists, so on a rebuilt database restore while the method is still disabled: enabling it first generates a new seed. Scans the chain the way a wallet restore does (gap limit 20) and returns `paid_index` and `next_index`. New addresses start after the last number that scan finds, so on a rebuilt database an address quoted and never paid can be issued again. Stay within 20 of the last one a wallet restore reaches; when all 20 are taken, an expired unpaid address is issued again. Run it again after the electrum server recovers if needed. It finishes even if the request times out. Audited |
  | `GET /api/admin/v1/payment_methods/{id}/scruple/deposits` | `payment_method_config::view` | Paginated. `status` filters: `detected`, `settled`, `reverted`, `ignored`. A `reverted` row with `settled` set was credited before it left the chain and needs a manual check |
- `onchain` - On-chain Bitcoin payments (LND wallet backend). `address_type` is one of `witness_pubkey_hash`, `nested_pubkey_hash`, `taproot_pubkey`.
- `fixedfloat` - Cryptocurrency payments through the FixedFloat exchange API (payment method `fixedfloat`). The customer picks a coin per payment (`coin` query parameter). The coins a company accepts are the config's `supported_currencies`, which for `fixedfloat` must be coins from `XMR`, `LTC`, `ETH` and `USDTTRC`; an empty list accepts all four. Coins are rejected on every other payment method, and a coin cannot be a company or plan currency. Each payment creates a FixedFloat order into that coin whose BTC destination is a fresh address from the company's `onchain` config, so an enabled `onchain` payment method is required as well: creating or enabling a `fixedfloat` config is rejected without one. Changes to the config apply to new payments without a restart. The BTC that arrives is settled by the on-chain watcher at the rate current on arrival. The response hides `api_key` and `api_secret` and returns `has_api_key` and `has_api_secret`. `afftax` is only sent together with `refcode`.

**Multiple Configurations:**
A company can have multiple payment method configurations for the same payment method type. This allows keeping disabled
legacy configurations that are still referenced by historical payments (e.g., VM payments, subscription payments) while
having newer active configurations.

**Processing Fees:**

- `processing_fee_rate` is a percentage (1.0 = 1%, 2.5 = 2.5%)
- `processing_fee_base` is in smallest currency units (e.g., 20 for €0.20, 100 for $1.00)
- For BTC, the value is in millisats (e.g., 1000000 for 1000 sats)
- When `processing_fee_base` is set, `processing_fee_currency` is required

**Security:**

- Configuration JSON may contain sensitive credentials (API keys, secrets)
- Ensure proper access controls are in place for payment method management
- Consider masking sensitive fields in API responses for audit logging

---

### Notes

**IP Space Prefix Sizes:**

- Smaller prefix numbers = larger networks (e.g., /22 = 1024 IPs)
- Larger prefix numbers = smaller networks (e.g., /24 = 256 IPs)
- `min_prefix_size` should be the largest number (smallest allocation)
- `max_prefix_size` should be the smallest number (largest allocation)
- Example: min=24, max=22 allows selling /24, /23, and /22 subnets

**RIR Validation:**

- All RIRs enforce minimum BGP announcement sizes for validation
- IPv4: Minimum prefix size is /24 (256 addresses)
- IPv6: Minimum prefix size is /48
- Prefix sizes are validated against RIR limits when creating/updating IP spaces
- Validation ensures compliance with industry-standard BGP routing requirements

**Pricing Structure:**

- Multiple pricing tiers can exist for the same IP space
- Each tier targets a specific prefix size (e.g., /24, /28, /32)
- One pricing entry per prefix size per space (enforced uniqueness)
- Prices are in smallest currency unit (cents for USD, millisats for BTC)

**IP Space Lifecycle:**

- `is_available=true, is_reserved=false` → Available for customer purchase
- `is_available=false` → Hidden from customer browsing
- `is_reserved=true` → Admin reserved, not for sale
- Cannot delete IP space with active subscriptions

**Public API vs Admin API:**

- Public API: CIDR blocks are hidden for security until purchase; uses `ip_version` field instead
- Admin API: Full CIDR information visible for management purposes

**Metadata Examples:**

```json
{
  "routing_requirements": "BGP announcement required",
  "upstream_provider": "Cogent",
  "asn": "AS64512",
  "notes": "IPv6 PI allocation from ARIN"
}
```

---

## Resource Cost Tracking

Optional, admin-only cost tracking (issue #82) used to compute profit/loss.
Costs are stored in a single generic `resource_cost` table weakly linked to any
resource via `(resource_type, resource_id)` — no schema change is needed to add
new cost-bearing resource kinds, and a single resource may carry multiple cost
records (e.g. a host with recurring rent **and** a one-time hardware investment).

Cost data is **never** exposed to end users. All amounts are in the smallest
currency units (cents for fiat, millisats for BTC). For an `ip_range` recurring
cost, `amount` is the cost per single IP.

The `generic` resource type covers costs **not tied to any internal entity**
(e.g. a colo cross-connect or upstream transit subscription): it carries a
free-form `label` and ignores `resource_id`.

**Permission resource:** `resource_cost` (Create/View/Update/Delete)

### List Resource Costs

`GET /api/admin/v1/resource_costs`

Query parameters:

- `limit` (default 50, max 100), `offset` (default 0)
- `resource_type` (optional): `vm_host` | `ip_range`
- `resource_id` (optional): filter to a single resource

### Get Resource Cost

`GET /api/admin/v1/resource_costs/{id}`

### Create Resource Cost

`POST /api/admin/v1/resource_costs`

```json
{
  "resource_type": "vm_host",
  "resource_id": 12,
  "cost_type": "recurring",
  "amount": 8000,
  "currency": "EUR",
  "interval_amount": 1,
  "interval_type": "month",
  "billing_start": "2026-01-01T00:00:00Z",
  "billing_end": null
}
```

Generic (unlinked) subscription cost — `resource_id` is ignored, `label` required:

```json
{
  "resource_type": "generic",
  "label": "Upstream transit (Cogent)",
  "cost_type": "recurring",
  "amount": 15000,
  "currency": "USD",
  "interval_amount": 1,
  "interval_type": "month"
}
```

One-time capital cost (break-even) example:

```json
{
  "resource_type": "vm_host",
  "resource_id": 12,
  "cost_type": "one_time",
  "amount": 250000,
  "currency": "EUR",
  "billing_start": "2025-11-15T00:00:00Z",
  "depreciation_months": 36
}
```

`depreciation_months` is the asset's useful life. With it set, the P/L report
expenses €2,500.00 straight-line over 36 months from November 2025 rather than
booking the whole €2,500.00 against that month. Omit it (or send `null`) to
expense the purchase immediately. It is rejected on `recurring` costs and must be
greater than zero.

### Update Resource Cost

`PATCH /api/admin/v1/resource_costs/{id}`

All fields optional. Interval/billing fields use PATCH-clear semantics: omit a
field to leave it unchanged, or send `null` to clear it.

```json
{ "amount": 9000, "billing_end": "2026-06-01T00:00:00Z" }
```

### Delete Resource Cost

`DELETE /api/admin/v1/resource_costs/{id}`

### Data Types

**AdminResourceCostDetail**

| Field           | Type                       | Notes                                             |
|-----------------|----------------------------|---------------------------------------------------|
| id              | u64                        |                                                   |
| resource_type   | `vm_host`\|`ip_range`\|`generic` | Weak link kind                              |
| resource_id     | u64                        | Id within the resource's table (no FK); 0 for `generic` |
| label           | string \| null             | Free-form label; required for `generic`           |
| cost_type       | `recurring` \| `one_time`  |                                                   |
| amount          | u64                        | Smallest currency units; per-IP for ip_range      |
| currency        | string                     | e.g. `USD`, `EUR`                                 |
| interval_amount | u64 \| null                | Required for `recurring`; null for `one_time`     |
| interval_type   | `hour`\|`day`\|`month`\|`year`\|null | Billing interval unit                           |
| billing_start   | datetime \| null           | Cost start / one-time purchase date               |
| billing_end     | datetime \| null           | Cost end date; null = still active/ongoing         |
| depreciation_months | u64 \| null            | Useful life for a `one_time` cost; null = expensed immediately |
| created         | datetime                   |                                                   |
| updated         | datetime                   |                                                   |

**Notes:**

- All cost fields are optional; a resource with no `resource_cost` rows simply
  has no cost data (no behaviour change).
- Currency conversion (when costs and revenues differ in currency) is deferred
  to a follow-up issue.
