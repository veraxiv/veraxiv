module veraxiv.local/integrations/decision

go 1.26.8

require veraxiv.local/contracts-conformance v0.0.0
require veraxiv.local/integrations/runtimeconfig v0.0.0

replace veraxiv.local/contracts-conformance => ../../packages/contracts/runtime/go
replace veraxiv.local/integrations/runtimeconfig => ../runtimeconfig
