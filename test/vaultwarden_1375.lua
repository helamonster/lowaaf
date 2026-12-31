-- Vaultwarden 1.37.5 route and request-shape compatibility checks.
-- Run: resty -I rootfs/etc/openresty test/vaultwarden_1375.lua
local mock = require "test.mock_ngx"
local core = require "waf.core"
local json = require "cjson.safe"
local app = require "waf.apps.vaultwarden"
app.mode = "block"
app.on_deny = nil

local id = "12345678-1234-4234-8234-123456789abc"
local org = "/api/organizations/" .. id .. "/users/" .. id
local function check(method, uri, body, expected, headers, form)
  headers = headers or {}
  if body ~= nil then headers["content-type"] = "application/json" end
  if form then headers["content-type"] = "application/x-www-form-urlencoded" end
  mock.set_request({ method=method, uri=uri, headers=headers,
    body=body ~= nil and assert(json.encode(body)) or (form and "form" or nil), form=form })
  local ok, err = pcall(core.run, app)
  if not ok and err ~= mock._EXIT then error(err) end
  assert(mock.was_denied() == expected, method .. " " .. uri .. " unexpected WAF result")
end

check("GET", "/.well-known/apple-app-site-association", nil, false, { ["User-Agent"]="swcd/1.0" })
check("GET", "/icons/www.bankofamerica.com/icon.png", nil, false, { ["User-Agent"]="okhttp/5.5.1" })
check("GET", "/icons/example.com/icon.png", nil, false, { ["User-Agent"]="okhttp/6.0" })
check("GET", "/icons/example.com/icon.png", nil, true, { ["User-Agent"]="okhttp/5.5.1 extra" })
check("GET", "/api/accounts/keys", nil, true, { ["User-Agent"]="okhttp/5.5.1" })
local dalvik = "Dalvik/2.1.0 (Linux; U; Android 16; Pixel 6 Pro Build/CP1A.260405.005)"
check("GET", "/icons/example.com/icon.png", nil, false, { ["User-Agent"]=dalvik })
check("GET", "/api/accounts/keys", nil, true, { ["User-Agent"]=dalvik })
check("POST", "/identity/accounts/register/verification-email-clicked", {email="a@example.test", emailVerificationToken="token"}, false)
check("POST", "/identity/accounts/register/verification-email-clicked", {email="a@example.test"}, true)
local registration_kdf = {kdfType=0, iterations=600000}
local registration_auth = {Kdf=registration_kdf, Salt="a@example.test", MasterPasswordAuthenticationHash=""}
local registration_unlock = {kdf=registration_kdf, salt="a@example.test", masterKeyWrappedUserKey="encrypted"}
for _, path in ipairs({"/identity/accounts/register/finish", "/identity/accounts/register"}) do
  check("POST", path, {email="a@example.test", kdf=0, kdfIterations=600000, key="encrypted", masterPasswordHash=""}, false)
  check("POST", path, {email="a@example.test", kdfType=0, iterations=600000, userSymmetricKey="encrypted", masterPasswordHash=""}, false)
  check("POST", path, {email="a@example.test", kdf=0, kdfIterations=600000, key="encrypted", master_password_hash=""}, false)
  check("POST", path, {email="a@example.test", MasterPasswordAuthentication=registration_auth, MasterPasswordUnlock=registration_unlock}, false)
  check("POST", path, {email="a@example.test", masterPasswordAuthentication={kdf=registration_kdf, salt="a@example.test", hash=""},
    masterPasswordUnlock={kdf=registration_kdf, salt="a@example.test", key="encrypted"}}, false)
  check("POST", path, {email="a@example.test", MasterPasswordAuthentication=registration_auth}, true)
  check("POST", path, {email="a@example.test", MasterPasswordAuthentication={Kdf=registration_kdf, Salt="a@example.test"}, MasterPasswordUnlock=registration_unlock}, true)
  check("POST", path, {email="a@example.test", MasterPasswordAuthentication=registration_auth, MasterPasswordUnlock={kdf=registration_kdf, salt="a@example.test"}}, true)
  check("POST", path, {email="a@example.test", kdf=0, kdfIterations=600000, key="encrypted"}, true)
  check("POST", path, {MasterPasswordAuthentication=registration_auth, MasterPasswordUnlock=registration_unlock}, true)
end
check("POST", "/identity/accounts/register/send-verification-email", {email="a@example.test",receiveMarketingEmails=false}, false)
check("POST", "/identity/accounts/register/send-verification-email", {email="a@example.test",receiveMarketingEmails="false"}, true)
check("GET", "/api/accounts/keys", nil, false)
check("POST", "/api/accounts/key-management/user-key-id", {userKeyId=string.rep("a", 32)}, false)
check("POST", "/api/accounts/key-management/user-key-id", {userKeyId=string.rep("a", 31)}, true)
local email_resend = "/api/two-factor/send-email-login"
-- Android password login omits both the null SSO token and device identifier.
check("POST", email_resend, {Email="a@example.test", MasterPasswordHash="hash"}, false)
check("POST", email_resend, {email="a@example.test", deviceIdentifier=id}, false)
check("POST", email_resend, {Email="a@example.test", DeviceIdentifier="invalid"}, true)
check("POST", email_resend, {Email="a@example.test", SsoEmail2FaSessionToken="token"}, true)
for _, provider in ipairs({"duo", "email", "yubikey", "webauthn/all"}) do
  local path = "/api/two-factor/" .. provider
  check("DELETE", path, {userVerificationToken="token"}, false)
  check("DELETE", path, {userVerificationToken="token", unexpected=true}, true)
end
local challenge = "/api/two-factor/get-webauthn-challenge"
check("POST", challenge, {userVerificationToken="token"}, false)
check("POST", challenge, {masterPasswordHash="legacy"}, false)
check("POST", challenge, {userVerificationToken=42}, true)
check("POST", challenge, {userVerificationToken=string.rep("x", 4097)}, true)
check("POST", challenge, {userVerificationToken="token", unexpected=true}, true)
check("PUT", org .. "/restore/vnext", nil, false)
check("PUT", org .. "/recover-account", {resetMasterPassword=false, resetTwoFactor=true}, false)
check("PUT", org .. "/recover-account", {
  authenticationData={salt="s", kdf={kdf=0,kdfIterations=1000}, masterPasswordAuthenticationHash=""},
  unlockData={salt="s", kdf={kdf=0,kdfIterations=1000}, masterKeyWrappedUserKey="key"},
  resetMasterPassword=true,
}, false)
check("PUT", org .. "/recover-account", {
  authenticationData={Salt="s", Kdf={kdf=0,kdfIterations=1000}, MasterPasswordAuthenticationHash="hash"},
  unlockData={salt="s", kdf={kdf=0,kdfIterations=1000}, masterKeyWrappedUserKey="key"},
  resetMasterPassword=true,
}, false)
check("PUT", org .. "/recover-account", {unexpected=true}, true)
local kdf = {kdfType=0, iterations=600000}
local auth = {Salt="a@example.test", Kdf=kdf, MasterPasswordAuthenticationHash=""}
local unlock = {salt="a@example.test", kdf=kdf, masterKeyWrappedUserKey="encrypted"}
for _, case in ipairs({{"/api/accounts/password", true}, {"/api/emergency-access/" .. id .. "/password", false}}) do
  local path, needs_current = case[1], case[2]
  local current = needs_current and "" or nil
  check("POST", path, {masterPasswordHash=current, authenticationData=auth, unlockData=unlock}, false)
  check("POST", path, {masterPasswordHash=current,
    authenticationData={salt="a@example.test", kdf=kdf, masterPasswordAuthenticationHash=""}, unlockData=unlock}, false)
  check("POST", path, {masterPasswordHash=current, newMasterPasswordHash="", key="encrypted"}, false)
  check("POST", path, {masterPasswordHash=current, authenticationData=auth}, true)
  check("POST", path, {masterPasswordHash=current, newMasterPasswordHash=""}, true)
  check("POST", path, {masterPasswordHash=current, authenticationData={Salt="a@example.test",Kdf=kdf}, unlockData=unlock}, true)
  check("POST", path, {masterPasswordHash=current, authenticationData=auth, unlockData={salt="a@example.test",kdf=kdf}}, true)
end
check("POST", "/api/accounts/password", {authenticationData=auth, unlockData=unlock}, true)
local kdf_path = "/api/accounts/kdf"
local kdf_auth_web = {salt="a@example.test", kdf=kdf, masterPasswordAuthenticationHash=""}
check("POST", kdf_path, {masterPasswordHash="", authenticationData=kdf_auth_web, unlockData=unlock}, false)
check("POST", kdf_path, {masterPasswordHash="", authenticationData=kdf_auth_web,
  unlockData={salt="a@example.test", kdf=kdf, masterKeyWrappedUserKey="encrypted", containedKeyId=ngx.null}}, false)
check("POST", kdf_path, {masterPasswordHash="", authenticationData=kdf_auth_web,
  unlockData={salt="a@example.test", kdf=kdf, masterKeyWrappedUserKey="encrypted", containedKeyId=string.rep("x", 257)}}, true)
check("POST", kdf_path, {masterPasswordHash="", authenticationData=auth, unlockData=unlock,
  newMasterPasswordHash="", key="encrypted"}, false)
check("POST", kdf_path, {authenticationData=auth, unlockData=unlock}, true)
check("POST", kdf_path, {masterPasswordHash="", unlockData=unlock}, true)
check("POST", kdf_path, {masterPasswordHash="", authenticationData=auth}, true)
check("POST", kdf_path, {masterPasswordHash="", authenticationData={Salt="a@example.test",Kdf=kdf}, unlockData=unlock}, true)
check("POST", kdf_path, {masterPasswordHash="", authenticationData=auth, unlockData=unlock, key=42}, true)
local two_factor_cases = {
  {"POST", "/api/two-factor/authenticator", {key="key", token=123456}},
  {"PUT", "/api/two-factor/authenticator", {key="key", token="123456"}},
  {"DELETE", "/api/two-factor/authenticator", {key="key"}},
  {"POST", "/api/two-factor/yubikey", {key1="key", nfc=true}},
  {"PUT", "/api/two-factor/yubikey", {key1="key", nfc=true}},
  {"POST", "/api/two-factor/duo", {host="example.test", clientId="id", clientSecret="secret"}},
  {"PUT", "/api/two-factor/duo", {host="example.test", clientId="id", clientSecret="secret"}},
  {"POST", "/api/two-factor/send-email", {email="a@example.test"}},
  {"PUT", "/api/two-factor/email", {email="a@example.test", token="123456"}},
  {"POST", "/api/two-factor/webauthn", {id=1, name="key", deviceResponse={id="id", rawId="id", type="public-key", extensions={}, response={attestationObject="data", clientDataJson="data", transports={"usb"}}}}},
  {"PUT", "/api/two-factor/webauthn", {id=1, name="key", deviceResponse={id="id", rawId="id", type="public-key", extensions={}, response={attestationObject="data", clientDataJson="data", transports={"usb"}}}}},
  {"DELETE", "/api/two-factor/webauthn", {id=1}},
}
for _, case in ipairs(two_factor_cases) do
  local method, path, body = case[1], case[2], case[3]
  body.userVerificationToken = "token"
  check(method, path, body, false)
  body.userVerificationToken = 42
  check(method, path, body, true)
end
local webauthn_request = {id=1, name="key", userVerificationToken="token", deviceResponse={
  id="id", rawId="id", type="public-key", extensions={unknown=true},
  response={attestationObject="data", clientDataJson="data", transports={"usb"}},
}}
check("PUT", "/api/two-factor/webauthn", webauthn_request, true)
webauthn_request.deviceResponse.extensions = {}
webauthn_request.deviceResponse.response.transports = {"bad transport"}
check("PUT", "/api/two-factor/webauthn", webauthn_request, true)
check("POST", "/identity/connect/token", nil, false, nil,
  {grant_type="send_access",client_id="web",scope="api.send.access",send_id="AAAAAAAAAAAAAAAAAAAAAA",password_hash_b64="hash"})
check("POST", "/identity/connect/token", nil, false, nil,
  {grant_type="send_access",client_id="send",scope="api.send.access",send_id="AAAAAAAAAAAAAAAAAAAAAA"})
check("POST", "/identity/connect/token", nil, false, nil,
  {grant_type="send_access",client_id="send",scope="api.send.access",send_id="AAAAAAAAAAAAAAAAAAAAAA",email="one@example.test",otp="123456"})
check("POST", "/identity/connect/token", nil, true, nil,
  {grant_type="send_access",client_id="send",send_id="AAAAAAAAAAAAAAAAAAAAAA",email="one@example.test",otp="invalid"})
for _, field in ipairs({"deviceResponse", "device_response"}) do
  local form = {grant_type="webauthn", client_id="web", token="token"}
  form[field] = '{}'
  check("POST", "/identity/connect/token", nil, false, nil, form)
end
check("POST", "/identity/connect/token", nil, true, nil,
  {grant_type="send_access",client_id="web",scope="api.send.access",send_id="invalid!"})
check("POST", "/identity/connect/token", nil, false, nil,
  {grant_type="password",client_id="mobile",username="a@example.test",password="",scope="api offline_access",deeplinkScheme="bitwarden"})
for _, remember in ipairs({"0", "0 ", "1"}) do
  check("POST", "/identity/connect/token", nil, false, nil,
    {grant_type="password",client_id="mobile",twoFactorRemember=remember})
end
for _, remember in ipairs({"1 ", "0  ", "2", "false"}) do
  check("POST", "/identity/connect/token", nil, true, nil,
    {grant_type="password",client_id="mobile",twoFactorRemember=remember})
end
check("POST", "/identity/connect/token", nil, true, nil,
  {grant_type="password",client_id="mobile",deeplinkScheme="not a scheme"})
local auth_request = {accessCode="code", deviceIdentifier=id, email="a@example.test",
  publicKey="key", type=0, fingerprintPhrase="one-two-three"}
check("POST", "/api/auth-requests", auth_request, false)
auth_request.type = 3
check("POST", "/api/auth-requests", auth_request, true)
auth_request.type = 0
auth_request.fingerprintPhrase = string.rep("a", 513)
check("POST", "/api/auth-requests", auth_request, true)
local cipher = {type=1, name="encrypted-name", login={}, encryptedByKeyId=string.rep("a", 32)}
check("PUT", "/api/ciphers/" .. id, cipher, false)
check("POST", "/api/ciphers", cipher, false)
-- Invalid data is rejected; compatibility mode also rejects valid V2 blobs
-- when disabled for a server such as 1.37.5 that would discard them.
cipher.data = "synthetic-opaque-data"
check("POST", "/api/ciphers", cipher, true)
check("PUT", "/api/ciphers/" .. id, cipher, true)
cipher.data = nil
check("POST", "/api/ciphers", {type=1, data="synthetic-opaque-data"}, true)
app.compatibility.cipher_v2 = false
check("POST", "/api/ciphers", {type=1, data='{"format_version":1}'}, true)
app.compatibility.cipher_v2 = true
check("PUT", "/api/ciphers/" .. id .. "/share", {cipher=cipher, collectionIds={id}}, false)
cipher.encryptedByKeyId = ngx.null
check("PUT", "/api/ciphers/" .. id, cipher, false)
cipher.encryptedByKeyId = string.rep("a", 257)
check("PUT", "/api/ciphers/" .. id, cipher, true)
cipher.encryptedByKeyId = 42
check("PUT", "/api/ciphers/" .. id, cipher, true)

local login_flag = {type=1, name="encrypted", login={httpAuthenticationEnabled=true}}
check("POST", "/api/ciphers", login_flag, false)
check("PUT", "/api/ciphers/" .. id, login_flag, false)
login_flag.login.httpAuthenticationEnabled = false
check("PUT", "/api/ciphers/" .. id, login_flag, false)
login_flag.login.httpAuthenticationEnabled = "true"
check("PUT", "/api/ciphers/" .. id, login_flag, true)

local file_send = {type=1, key="encrypted", name="encrypted", deletionDate="2026-12-21T00:00:00Z",
  disabled=false, file={fileName="encrypted", id=string.rep("a", 64), size=12}}
check("PUT", "/api/sends/" .. id, file_send, false)
file_send.authType = 0
check("POST", "/api/sends/file/v2", file_send, true)
check("PUT", "/api/sends/" .. id, file_send, true)
file_send.authType = 1
check("POST", "/api/sends/file/v2", file_send, true)
check("PUT", "/api/sends/" .. id, file_send, false) -- password can be retained
file_send.password = ""
check("POST", "/api/sends/file/v2", file_send, false)
file_send.authType, file_send.password = nil, nil
local text_send = {type=0, key="encrypted", name="encrypted", deletionDate="2026-12-21T00:00:00Z",
  disabled=false, text={text="encrypted"}, authType=0}
check("POST", "/api/sends", text_send, true)
text_send.authType = 1
check("POST", "/api/sends", text_send, true)
text_send.password = "derived"
check("POST", "/api/sends", text_send, false)
text_send.authType, text_send.password = 2, nil
check("POST", "/api/sends", text_send, false)
file_send.file.size = "12"
check("PUT", "/api/sends/" .. id, file_send, false)
file_send.file.id = id
check("PUT", "/api/sends/" .. id, file_send, false)
file_send.file.size = "legacy size"
check("PUT", "/api/sends/" .. id, file_send, false)
file_send.file.size = true
check("PUT", "/api/sends/" .. id, file_send, true)
file_send.file.size = 2147483648
check("PUT", "/api/sends/" .. id, file_send, true)
file_send.file.size = 12
file_send.file.id = "bad/id"
check("PUT", "/api/sends/" .. id, file_send, true)

-- New Vaultwarden item types: values are encrypted strings, including dates.
local item_types = {
  {6, "bankAccount", {bankName="encrypted", nameOnAccount="encrypted", accountType="encrypted",
    accountNumber="encrypted", routingNumber="encrypted", branchNumber="encrypted", pin="encrypted",
    swiftCode="encrypted", iban="encrypted", bankContactPhone="encrypted"}},
  {7, "driversLicense", {firstName="encrypted", middleName="encrypted", lastName="encrypted",
    licenseNumber="encrypted", dateOfBirth="encrypted", issuingCountry="encrypted", issuingState="encrypted",
    issuingAuthority="encrypted", issueDate="encrypted", expirationDate="encrypted", licenseClass="encrypted"}},
  {8, "passport", {surname="encrypted", givenName="encrypted", dateOfBirth="encrypted", birthPlace="encrypted",
    sex="encrypted", nationality="encrypted", passportNumber="encrypted", passportType="encrypted",
    issuingCountry="encrypted", issuingAuthority="encrypted", issueDate="encrypted", expirationDate="encrypted",
    nationalIdentificationNumber="encrypted"}},
}
for _, item in ipairs(item_types) do
  local value = {type=item[1], name="encrypted", encryptedByKeyId=string.rep("a", 32)}
  value[item[2]] = item[3]
  check("POST", "/api/ciphers", value, false)
  check("PUT", "/api/ciphers/" .. id, value, false)
  check("PUT", "/api/ciphers/" .. id .. "/share", {cipher=value, collectionIds={id}}, false)
  value[item[2]] = nil
  check("PUT", "/api/ciphers/" .. id, value, true)
  value[item[2]] = {unexpected="encrypted"}
  check("PUT", "/api/ciphers/" .. id, value, true)
end

local function b64(value)
  return (ngx.encode_base64(assert(json.encode(value))):gsub("=", ""):gsub("+", "-"):gsub("/", "_"))
end
local vars = ngx.var
ngx.var = setmetatable({http_host="example.test"}, {__index=vars})
local token = b64({alg="RS256",typ="JWT"}) .. "." ..
  b64({nbf=os.time()-1,exp=os.time()+3600,iss="https://example.test|send",sub=id}) .. ".c2ln"
local wrong_issuer = b64({alg="RS256",typ="JWT"}) .. "." ..
  b64({nbf=os.time()-1,exp=os.time()+3600,iss="https://example.test|login",sub=id}) .. ".c2ln"
for _, path in ipairs({"/api/sends/access", "/api/sends/access/file/abc123"}) do
  check("POST", path, nil, false, {authorization="Bearer " .. token})
  check("POST", path, nil, true, {authorization="Bearer " .. wrong_issuer})
  check("POST", path, {unexpected=true}, true, {authorization="Bearer " .. token})
end
print("Vaultwarden 1.37.5 route checks passed")
