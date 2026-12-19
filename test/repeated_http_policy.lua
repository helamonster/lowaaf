-- Synthetic policy for test/repeated_http.sh. Not a deployable app policy.
local T = require "waf.types"
local repeated = T.repeated(T.string({ enum = { a=true, b=true } }), { max=2 })
local schema = T.object({ tag = repeated }, { required = { tag=true } })
local scalar = T.object({ tag = T.string({ enum = { a=true, b=true } }) }, { required = { tag=true } })
local aliases = { { "tag", "TAG" } }
return {
  name = "repeat-test", mode = "block", verbose = 2,
  defaults = { allowed_methods = { GET=true, POST=true }, max_body=65536, repeated_query="observe" },
  routes = {
    { name="legacy", method="GET", path=[[^/legacy$]], repeated_query="off", query=scalar, no_body=true },
    { name="default observe", method="GET", path=[[^/default-observe$]], no_body=true },
    { name="observe", method="GET", path=[[^/observe$]], repeated_query="observe", query=scalar, no_body=true },
    { name="observe unschematized", method="GET", path=[[^/observe-unconstrained$]], repeated_query="observe", no_body=true },
    { name="reject", method="GET", path=[[^/reject$]], repeated_query="reject", query=scalar, no_body=true },
    { name="reject unschematized", method="GET", path=[[^/reject-unconstrained$]], repeated_query="reject", no_body=true },
    { name="validate", method="GET", path=[[^/validate$]], repeated_query="validate", query_repeat_aliases=aliases, query=schema, no_body=true },
    { name="validate scalar", method="GET", path=[[^/validate-scalar$]], repeated_query="validate", query=scalar, no_body=true },
    { name="validate any", method="GET", path=[[^/validate-any$]], repeated_query="validate",
      query=T.object({ tag=T.any() }), no_body=true },
    { name="validate array", method="GET", path=[[^/validate-array$]], repeated_query="validate",
      query=T.object({ tag=T.array(T.string()) }), no_body=true },
    { name="validate alternatives", method="GET", path=[[^/validate-alternatives$]], repeated_query="validate",
      query_schemas={ T.object({ tag=T.any() }), schema }, no_body=true },
    { name="validate nullable", method="GET", path=[[^/validate-nullable$]], repeated_query="validate",
      query=T.object({ tag=T.nullable(repeated) }), no_body=true },
    { name="validate wrapped", method="GET", path=[[^/validate-wrapped$]], repeated_query="validate",
      query=T.object({ tag=T.with_check(repeated, function() return true end) }), no_body=true },
    { name="validate dictionary", method="GET", path=[[^/validate-dictionary$]], repeated_query="validate",
      query=T.dict(repeated), no_body=true },
    { name="missing query schema", method="GET", path=[[^/missing-query-schema$]], repeated_query="validate", no_body=true },
    { name="form reject", method="POST", path=[[^/form-reject$]], repeated_form="reject", form_repeat_aliases=aliases,
      content_type="application/x-www-form-urlencoded", form=scalar },
    { name="form validate", method="POST", path=[[^/form-validate$]], repeated_form="validate", form_repeat_aliases=aliases,
      content_type="application/x-www-form-urlencoded", form=schema },
    { name="form validate any", method="POST", path=[[^/form-validate-any$]], repeated_form="validate",
      content_type="application/x-www-form-urlencoded", form=T.object({ tag=T.any() }) },
    { name="form limit", method="POST", path=[[^/form-limit$]], repeated_form="reject",
      content_type="application/x-www-form-urlencoded", form=T.dict(T.string()) },
    { name="multipart validate", method="POST", path=[[^/multipart-validate$]], repeated_form="validate",
      content_type="multipart/form-data", form=schema },
    { name="multipart observe", method="POST", path=[[^/multipart-observe$]], repeated_form="observe",
      content_type="multipart/form-data", form=T.object({ tag=T.repeated(T.string(), { max=205 }) }) },
    { name="missing form schema", method="POST", path=[[^/missing-form-schema$]], repeated_form="reject",
      content_type="application/x-www-form-urlencoded" },
  },
}
