# CWE-89 SQL Injection Notes

source_url: https://cwe.mitre.org/data/definitions/89

## Constraint
The product must neutralize special elements used in SQL commands.
Do not dynamically construct SQL strings with externally influenced input.

## Principle
Use parameterization to separate code and data.
Use framework or persistence layers that reduce direct string-based query construction.

## Case
Consequence case: attackers read or modify database data through injection.
Consequence case: authentication and authorization checks can be bypassed by SQL manipulation.

## Process
Use least-privilege database accounts and isolated task-specific credentials.
Duplicate critical validation checks on server side even if client performs checks.
