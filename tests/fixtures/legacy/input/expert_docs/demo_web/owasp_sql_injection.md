# OWASP SQL Injection Notes

source_url: https://owasp.org/www-community/attacks/SQL_Injection

## Constraint
Applications must not concatenate untrusted input into SQL query strings.
Developers should use prepared statements and parameterized queries.
Database connections should run with least privilege.

## Case
A typical SQL injection case appears when user input like `' OR '1'='1` changes query logic.
A second case appears when injected payload chains commands and executes destructive statements.

## Process
Security review should check all SQL construction points from source to sink.
Testing process should include injection payloads in request parameters and headers.

## Principle
Separate control plane from data plane in query execution.
Treat all user input as untrusted and validate on server side before query building.
