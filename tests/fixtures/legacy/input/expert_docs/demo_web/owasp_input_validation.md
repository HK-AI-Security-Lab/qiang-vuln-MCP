# OWASP Input Validation Cheat Sheet Notes

source_url: https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html

## Constraint
Input validation must be implemented on the server side.
Validation should apply to all untrusted sources, not only web forms.

## Principle
Use allowlist strategy as primary validation approach.
Apply both syntactic validation and semantic validation.
Input validation is defense in depth and should complement parameterization.

## Process
Validation process should run as early as possible in request flow.
Use schema validation, type conversion, length/range checks, and strict exception handling.
Log high-severity events when values are outside known-safe options.

## Case
A weak denylist-only validation case is bypassed by malicious payload mutation.
A strong allowlist + server-side validation case blocks malformed attacker input.
