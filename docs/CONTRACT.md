# Third-party account boundary

A future adapter checks one curated provider's authenticated account result
using a maintained OpenID Connect client. Arbitrary providers are refused;
profile data, tokens and raw identifiers do not enter cvld outputs or persisted
member data. No provider list, adapter or live account flow is implemented.

`cfbk` owns provider ordering/fallback and `crbk` owns requirements. Each gate
invocation checks one provider result.

No local security primitive, confidence ranking or accepting placeholder may
be introduced. Registry publication, paid operations and live provider calls
are outside this configuration task. Empty production coverage must fail;
real owner/provider contracts and adversarial tests are required before any
implementation can claim verification.
