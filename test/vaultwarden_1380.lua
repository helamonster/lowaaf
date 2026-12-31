-- Vaultwarden 1.38.0 route compatibility checks.
-- Run: resty -I rootfs/etc/openresty test/vaultwarden_1380.lua
local mock = require "test.mock_ngx"
local core = require "waf.core"
local app = require "waf.apps.vaultwarden"
local json = require "cjson.safe"
app.mode = "block"
app.on_deny = nil

local function check(method, uri, body, denied, query)
  mock.set_request({method=method, uri=uri, body=type(body) == "table" and assert(json.encode(body)) or body,
    headers=type(body) == "table" and {["content-type"]="application/json"} or nil, query=query})
  local ok, err = pcall(core.run, app)
  if not ok and err ~= mock._EXIT then error(err) end
  assert(mock.was_denied() == denied, method .. " " .. uri .. " unexpected WAF result")
end

for _, uri in ipairs({
  "/api/accounts/key-management/key-rotation-data",
  "/identity/accounts/webauthn/assertion-options",
}) do
  check("GET", uri, nil, false)
  check("GET", uri, "unexpected body", true)
  check("POST", uri, nil, true)
  check("GET", uri .. "/extra", nil, true)
end

local org = "12345678-1234-4234-8234-123456789abc"
local email_send = {type=0, key="encrypted", name="encrypted", deletionDate="2026-12-31T00:00:00Z",
  disabled=false, text={text="encrypted"}, authType=0, emails="one@example.test, two@example.test"}
check("POST", "/api/sends", email_send, false)
check("PUT", "/api/sends/" .. org, email_send, false)
email_send.type, email_send.text, email_send.file = 1, nil, {fileName="encrypted"}
check("POST", "/api/sends/file/v2", email_send, false)
email_send.type, email_send.text, email_send.file = 0, {text="encrypted"}, nil
email_send.deletionDate = "2027-01-05T05:23:54+00:00"
check("POST", "/api/sends", email_send, false)
email_send.deletionDate = "2027-01-05T05:23:54-06:00"
check("POST", "/api/sends", email_send, false)
email_send.deletionDate = "2027-01-05T05:23:54+0000"
check("POST", "/api/sends", email_send, true)
email_send.deletionDate = "2026-12-31T00:00:00Z"
email_send.emails = nil
check("POST", "/api/sends", email_send, true)
check("PUT", "/api/sends/" .. org, email_send, true)
for _, bad in ipairs({"", " ", "one@example.test,,two@example.test", "invalid", "one@example.test\n"}) do
  email_send.emails = bad
  check("POST", "/api/sends", email_send, true)
end
email_send.emails = {"one@example.test"}
check("POST", "/api/sends", email_send, true)
email_send.emails = "one@example.test"
email_send.authType = 2
check("POST", "/api/sends", email_send, true)
email_send.emails, email_send.authType = nil, 3
check("POST", "/api/sends", email_send, true)
local org_base = "/api/organizations/" .. org
local member_restore = org_base .. "/users/" .. org .. "/restore/vnext"
check("PUT", member_restore, nil, false)
check("PUT", member_restore, {}, false)
check("PUT", member_restore, {defaultUserCollectionName="encrypted"}, false)
check("PUT", member_restore, {defaultUserCollectionName=42}, true)
check("PUT", member_restore, {defaultUserCollectionName=string.rep("a",1001)}, true)
check("PUT", member_restore, {unexpected=true}, true)
check("POST", org_base .. "/users/" .. org .. "/confirm", {key="key", defaultUserCollectionName="encrypted"}, false)
check("PUT", org_base .. "/users/" .. org, {type=2, defaultUserCollectionName="encrypted"}, false)
check("PUT", org_base .. "/policies/5", {policy={enabled=true}, metadata={defaultUserCollectionName="encrypted"}}, false)
check("PUT", org_base .. "/policies/5", {enabled=true}, false) -- legacy form
check("PUT", org_base .. "/policies/5", {policy={enabled=true}, metadata={defaultUserCollectionName=123}}, true)
check("PUT", org_base .. "/users/restore", {ids={org}, defaultUserCollectionName="encrypted"}, false)
check("PUT", org_base .. "/users/restore", {ids={org}, defaultUserCollectionName=42}, true)
check("PUT", org_base .. "/users/revoke-self", nil, false)
check("PUT", org_base .. "/users/revoke-self", "unexpected", true)
check("POST", org_base .. "/users/revoke-self", nil, true)
for _, suffix in ipairs({"shared-folders", "shared-folders_v2", "shared-folders-admin"}) do
  local path = "/api/ciphers/" .. org .. "/" .. suffix
  check("PUT", path, {sharedFolderIds={org}}, false)
  check("PUT", path, {SharedFolderIds={org}}, false)
  check("PUT", path, {sharedFolderIds={"invalid"}}, true)
  check("PUT", path, {}, true)
  check("POST", path, {sharedFolderIds={org}}, true)
end
local bulk_folders = "/api/ciphers/bulk-shared-folders"
check("POST", bulk_folders, {organizationId=org, cipherIds={org}, sharedFolderIds={org}, removeSharedFolders=false}, false)
check("POST", bulk_folders, {organizationId=org, cipherIds={org}, sharedFolderIds={org}, removeSharedFolders="false"}, true)
check("POST", bulk_folders, {organizationId=org, cipherIds={org}, sharedFolderIds={org}}, true)
check("GET", org_base .. "/private-key", nil, false)
check("GET", "/api/ciphers/" .. org .. "/attachment/abc123/admin", nil, false)
check("GET", "/api/ciphers/" .. org .. "/attachment/abc123/admin", "unexpected", true)
check("GET", org_base .. "/users/keys/pending-v2-upgrades", nil, false, {continuationToken=org})
check("GET", org_base .. "/users/keys/pending-v2-upgrades", nil, true, {continuationToken="bad"})
local upgrades_path = org_base .. "/users/keys/v2-upgrades"
check("POST", upgrades_path, {upgrades={{organizationUserId=org, userKeyId=string.rep("a",32), accountRecoveryKey="key"}}}, false)
check("POST", upgrades_path, {upgrades={{organizationUserId=org, userKeyId="bad"}}}, true)
check("POST", upgrades_path, {upgrades={{userKeyId=string.rep("a",32)}}}, true)
local org_key_path = org_base .. "/keys/organization-key-id"
check("POST", org_key_path, {organizationKeyId=string.rep("a",32)}, false)
check("POST", org_key_path, {organizationKeyId=string.rep("A",32)}, true)
check("GET", org_key_path, nil, true)
local device_keys_path = "/api/devices/" .. org .. "/keys"
local device_keys = {encryptedUserKey="user", encryptedPublicKey="public", encryptedPrivateKey="private"}
check("PUT", device_keys_path, device_keys, false)
check("PUT", device_keys_path, {EncryptedUserKey="user", EncryptedPublicKey="public", EncryptedPrivateKey="private"}, false)
check("PUT", device_keys_path, {encryptedUserKey="user", EncryptedPublicKey="public", encryptedPrivateKey="private"}, false)
check("PUT", device_keys_path, {encryptedUserKey="user", encryptedPublicKey="public"}, true)
check("PUT", device_keys_path, {encryptedUserKey="user", encryptedPublicKey=12, encryptedPrivateKey="private"}, true)
check("PUT", device_keys_path, {encryptedUserKey="user", encryptedPublicKey="public", encryptedPrivateKey="private", unexpected=true}, true)
check("POST", device_keys_path, device_keys, true)
check("PUT", "/api/devices/not-a-uuid/keys", device_keys, true)
check("POST", "/api/devices/lost-trust", nil, false)
check("POST", "/api/devices/lost-trust", "unexpected", true)
check("POST", "/api/devices/untrust", {devices={org}}, false)
check("POST", "/api/devices/untrust", {devices={"invalid"}}, true)
check("POST", "/api/devices/untrust", {}, true)
check("GET", "/api/devices/untrust", nil, true)
for _, uri in ipairs({"/api/webauthn/attestation-options", "/api/webauthn/assertion-options",
  "/api/webauthn/" .. org .. "/delete"}) do
  check("POST", uri, {masterPasswordHash="hash"}, false)
  check("POST", uri, {otp="123456"}, false)
  check("POST", uri, {unexpected=true}, true)
  check("GET", uri, nil, true)
end
local create_passkey = {name="test", token="token", supportsPrf=false, deviceResponse={
  id="id", rawId="aWQ", type="public-key", extensions={},
  response={attestationObject="blob", clientDataJson="data"}}}
check("POST", "/api/webauthn", create_passkey, false)
create_passkey.deviceResponse.response.attestationObject = nil
check("POST", "/api/webauthn", create_passkey, true)
create_passkey.deviceResponse.response.AttestationObject = "blob"
check("POST", "/api/webauthn", create_passkey, false)
create_passkey.deviceResponse.extensions = {unexpected=true}
check("POST", "/api/webauthn", create_passkey, true)
local update_passkey = {token="token", encryptedUserKey="key", encryptedPublicKey="key", encryptedPrivateKey="key",
  deviceResponse={id="id", rawId="aWQ", type="public-key", extensions={},
    response={authenticatorData="data", signature="sig", clientDataJSON="data", userHandle="handle"}}}
check("PUT", "/api/webauthn", update_passkey, false)
update_passkey.deviceResponse.response.signature = nil
check("PUT", "/api/webauthn", update_passkey, true)
check("DELETE", "/api/webauthn/" .. org .. "/delete", nil, true)
check("POST", "/api/webauthn/not-a-uuid/delete", {}, true)
local details = "/api/ciphers/organization-details"
check("GET", details .. "/assigned", nil, false, {organizationId=org})
check("GET", details .. "/assigned", nil, true, {})
check("GET", details .. "/assigned", nil, true, {organizationId=org, unexpected="true"})
check("GET", details, nil, false, {organizationId=org})
check("GET", details, nil, false, {organizationId=org, includeMemberItems="false"})
check("GET", details, nil, false, {organizationId=org, includeMemberItems="true"})
check("GET", details, nil, true, {organizationId=org, includeMemberItems="invalid"})
check("GET", details, nil, true, {includeMemberItems="false"})
check("GET", details, nil, true, {organizationId=org, unexpected="false"})

local kdf = {kdfType=0, iterations=600000}
local registration = {
  email="v2@example.test",
  masterPasswordAuthentication={kdf=kdf, salt="v2@example.test", masterPasswordAuthenticationHash="hash"},
  masterPasswordUnlock={kdf=kdf, salt="v2@example.test", masterKeyWrappedUserKey="key", containedKeyId=string.rep("a", 32)},
  accountKeys={userKeyEncryptedAccountPrivateKey="key", accountPublicKey="public",
    publicKeyEncryptionKeyPair={wrappedPrivateKey="key", publicKey="public", signedPublicKey="signature"},
    signatureKeyPair={signatureAlgorithm="ed25519", wrappedSigningKey="key", verifyingKey="public"},
    securityState={securityState="state", securityVersion=2}},
}
for _, path in ipairs({"/identity/accounts/register/finish", "/identity/accounts/register"}) do
  check("POST", path, registration, false)
  registration.masterPasswordUnlock.containedKeyId = "invalid"
  check("POST", path, registration, true)
  registration.masterPasswordUnlock.containedKeyId = string.rep("a", 32)
  registration.accountKeys.signatureKeyPair.signatureAlgorithm = "unknown"
  check("POST", path, registration, true)
  registration.accountKeys.signatureKeyPair.signatureAlgorithm = "ed25519"
  registration.accountKeys.securityState.unexpected = true
  check("POST", path, registration, true)
  registration.accountKeys.securityState.unexpected = nil
  registration.accountKeys.signatureKeyPair.verifyingKey = nil
  check("POST", path, registration, true)
  registration.accountKeys.signatureKeyPair.verifyingKey = "public"
end

local keys_path = "/api/accounts/keys"
check("POST", keys_path, {encryptedPrivateKey="key", publicKey="public"}, false)
check("POST", keys_path, {EncryptedPrivateKey="key", PublicKey="public"}, false)
check("POST", keys_path, {EncryptedPrivateKey="key", publicKey="public"}, false)
check("POST", keys_path, {encryptedPrivateKey="key", PublicKey="public", accountKeys=registration.accountKeys,
  userKeyId=string.rep("a",32)}, false)
check("POST", keys_path, {EncryptedPrivateKey="key"}, true)
check("POST", keys_path, {EncryptedPrivateKey=123, PublicKey="public"}, true)
check("POST", keys_path, {EncryptedPrivateKey="key", PublicKey="public", userKeyId="bad"}, true)
check("POST", keys_path, {EncryptedPrivateKey="key", PublicKey="public", extra=true}, true)
-- The aliases are not accepted by the separate organization key model.
check("POST", "/api/organizations/" .. org .. "/keys", {EncryptedPrivateKey="key", PublicKey="public"}, true)

local bulk_share_path = "/api/ciphers/share"
local shared_cipher = {type=1, name="encrypted", login={}}
check("PUT", bulk_share_path, {ciphers={shared_cipher}, collectionIds={org}}, false)
check("PUT", bulk_share_path, {Ciphers={shared_cipher}, CollectionIds={org}}, false)
check("PUT", bulk_share_path, {Ciphers={shared_cipher}, collectionIds={org}}, false)
check("PUT", bulk_share_path, {Ciphers={shared_cipher}}, true)
check("PUT", bulk_share_path, {Ciphers={{type=1, name="encrypted"}}, CollectionIds={org}}, true)
check("PUT", bulk_share_path, {Ciphers={shared_cipher}, CollectionIds={"bad"}}, true)
check("PUT", bulk_share_path, {Ciphers={shared_cipher}, CollectionIds={org}, extra=true}, true)

local jit = {
  masterPasswordAuthentication=registration.masterPasswordAuthentication,
  masterPasswordUnlock=registration.masterPasswordUnlock,
  accountKeys=registration.accountKeys, orgIdentifier="organization", acceptOrganizationInvite=true,
}
local jit_path = "/api/sso-jit-provision-finish/password"
check("POST", jit_path, jit, false)
jit.accountKeys = nil
jit.keys = {encryptedPrivateKey="key", publicKey="public"}
check("POST", jit_path, jit, false)
jit.keys = nil
check("POST", jit_path, jit, true)
jit.keys = {encryptedPrivateKey="key", publicKey="public"}
jit.acceptOrganizationInvite = "true"
check("POST", jit_path, jit, true)
jit.acceptOrganizationInvite = true
jit.masterPasswordUnlock.containedKeyId = "invalid"
check("POST", jit_path, jit, true)
jit.masterPasswordUnlock.containedKeyId = string.rep("a",32)
check("GET", jit_path, nil, true)
check("POST", "/api/accounts/set-password", {
  masterPasswordAuthentication=jit.masterPasswordAuthentication,
  masterPasswordUnlock=jit.masterPasswordUnlock, accountKeys=registration.accountKeys,
}, false)
check("POST", "/api/accounts/set-password", {kdf=0, kdfIterations=600000, key="key", masterPasswordHash="hash"}, false)
check("POST", "/api/accounts/set-password", {masterPasswordUnlock=jit.masterPasswordUnlock}, true)
local discovery_path = "/api/organizations/domain/sso/verified"
check("POST", discovery_path, nil, false)
check("POST", discovery_path, {email="sso@example.test"}, false)
check("POST", discovery_path, {email="invalid"}, true)
check("POST", discovery_path, {email="sso@example.test", unexpected=true}, true)
check("POST", discovery_path, "{bad", true)
check("GET", "/identity/connect/oidc-signin", nil, false,
  {code="code", state="state", session_state="session", iss="http://issuer.example.test"})
check("GET", "/identity/connect/oidc-signin", nil, true, {unexpected="value"})

local cipher_path = "/api/ciphers"
local blob = '{"format_version":1,"ciphertext":"synthetic"}'
assert(app.compatibility.cipher_v2 == true, "V2 cipher support must be enabled by default")
check("POST", cipher_path, {type=1, data=blob}, false)
app.compatibility.cipher_v2 = false
check("POST", cipher_path, {type=1, data=blob}, true)
app.compatibility.cipher_v2 = true
for _, method in ipairs({"POST", "PUT"}) do
  local path = method == "POST" and cipher_path or cipher_path .. "/" .. org
  check(method, path, {type=1, data=blob}, false)
  check(method, path, {type=1, data=blob, name=ngx.null, login=ngx.null}, false)
  check(method, path, {type=1, name="legacy", login={}}, false)
  check(method, path, {type=1, data=blob, name="would-be-discarded"}, true)
  check(method, path, {type=1, data=blob, login={}}, true)
  check(method, path, {type=1, data='{"other":1}'}, true)
  check(method, path, {type=1, data="not JSON"}, true)
  check(method, path, {type=1, data=12}, true)
  check(method, path, {type=1, data=string.rep("a", 500001)}, true)
  check(method, path, {type=1}, true)
end
check("PUT", cipher_path .. "/" .. org .. "/share",
  {cipher={type=1, data=blob}, collectionIds={org}}, false)
check("PUT", cipher_path .. "/" .. org .. "/share",
  {cipher={type=1, data=blob, name="discarded"}, collectionIds={org}}, true)
check("PUT", cipher_path .. "/" .. org,
  {type=1, data=blob, fields={}, passwordHistory={}}, false)
check("PUT", cipher_path .. "/" .. org,
  {type=1, data=blob, fields={{name="would-be-discarded"}}}, true)
check("PUT", cipher_path .. "/" .. org,
  {type=1, data=blob, passwordHistory={{password="x", lastUsedDate="2026-12-25T00:00:00Z"}}}, true)
app.compatibility.cipher_v2 = true

local rotation = {
  oldUserKeyId=string.rep("a",32), newUserKeyId=string.rep("b",32),
  wrappedAccountCryptographicState={
    publicKeyEncryptionKeyPair={wrappedPrivateKey="key", publicKey="public", signedPublicKey="signature"},
    signatureKeyPair={signatureAlgorithm="ed25519", wrappedSigningKey="key", verifyingKey="public"},
    securityState={securityState="state", securityVersion=2},
  },
  unlockData={emergencyAccessUnlockData={}, organizationAccountRecoveryUnlockData={},
    passkeyUnlockData={}, deviceKeyUnlockData={}},
  accountData={ciphers={{type=1, id=org, data=blob, fields={}, passwordHistory={}}}, folders={}, sends={}},
  unlockMethodData={unlockMethod=1, masterPasswordUnlockData={salt="v2@example.test", kdf=kdf,
    masterKeyWrappedUserKey="key", containedKeyId=string.rep("b",32)}},
}
local rotate_path = "/api/accounts/key-management/rotate-user-keys"
check("POST", rotate_path, rotation, false)
rotation.unlockData.deviceKeyUnlockData={{deviceId=org, encryptedUserKey="key", encryptedPublicKey="key"}}
rotation.unlockData.passkeyUnlockData={{id=org, encryptedUserKey="key", encryptedPublicKey="key"}}
check("POST", rotate_path, rotation, false)
rotation.unlockData.deviceKeyUnlockData[1].deviceId="invalid"
check("POST", rotate_path, rotation, true)
rotation.unlockData.deviceKeyUnlockData[1].deviceId=org
rotation.wrappedAccountCryptographicState.signatureKeyPair.signatureAlgorithm="invalid"
check("POST", rotate_path, rotation, true)
rotation.wrappedAccountCryptographicState.signatureKeyPair.signatureAlgorithm="ed25519"
rotation.accountData.unexpected=true
check("POST", rotate_path, rotation, true)
check("GET", rotate_path, nil, true)

local password_rotation = {
  oldMasterKeyAuthenticationHash="hash", oldUserKeyId=string.rep("a",32), newUserKeyId=string.rep("b",32),
  accountUnlockData={
    masterPasswordUnlockData={kdfType=0, kdfIterations=600000, email="v2@example.test",
      masterKeyAuthenticationHash="hash", masterKeyEncryptedUserKey="key",
      masterPasswordSalt="v2@example.test", containedKeyId=string.rep("b",32)},
    emergencyAccessUnlockData={}, organizationAccountRecoveryUnlockData={},
    passkeyUnlockData={}, deviceKeyUnlockData={},
  },
  accountKeys=registration.accountKeys,
  accountData={ciphers={{type=1, id=org, data=blob, fields={}, passwordHistory={}}}, folders={}, sends={}},
}
local password_rotate_path = "/api/accounts/key-management/rotate-user-account-keys"
check("POST", password_rotate_path, password_rotation, false)
password_rotation.accountUnlockData.masterPasswordUnlockData.containedKeyId="bad"
check("POST", password_rotate_path, password_rotation, true)

print("Vaultwarden 1.38.0 route checks passed")
