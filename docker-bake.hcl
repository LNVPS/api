// Bake definition for the 5 main service images. All targets share one
// Dockerfile whose builder stage compiles the whole workspace once; each
// target just picks a different runtime stage. `docker buildx bake` builds
// them in a single graph so the expensive Rust build runs exactly once.

variable "REGISTRY" {
  default = "harbor.v0l.io"
}

variable "TAG" {
  default = "latest"
}

variable "HOST_INFO_IMAGE" {
  default = "harbor.v0l.io/lnvps/lnvps-host-info:latest"
}

variable "REGISTRY_USER" {
  default = ""
}

group "default" {
  targets = ["lnvps-api", "lnvps-api-admin", "lnvps-operator", "lnvps-nostr", "lnvps-agent"]
}

target "_common" {
  context    = "."
  dockerfile = "Dockerfile"
  args = {
    HOST_INFO_IMAGE = HOST_INFO_IMAGE
    REGISTRY_USER   = REGISTRY_USER
  }
  secret = ["type=env,id=registry_pass,env=REGISTRY_PASS"]
}

target "lnvps-api" {
  inherits = ["_common"]
  target   = "lnvps-api"
  tags     = ["${REGISTRY}/lnvps/lnvps-api:${TAG}"]
}

target "lnvps-api-admin" {
  inherits = ["_common"]
  target   = "lnvps-api-admin"
  tags     = ["${REGISTRY}/lnvps/lnvps-api-admin:${TAG}"]
}

target "lnvps-operator" {
  inherits = ["_common"]
  target   = "lnvps-operator"
  tags     = ["${REGISTRY}/lnvps/lnvps-operator:${TAG}"]
}

target "lnvps-nostr" {
  inherits = ["_common"]
  target   = "lnvps-nostr"
  tags     = ["${REGISTRY}/lnvps/lnvps-nostr:${TAG}"]
}

target "lnvps-agent" {
  inherits = ["_common"]
  target   = "lnvps-agent"
  tags     = ["${REGISTRY}/lnvps/lnvps-agent:${TAG}"]
}
