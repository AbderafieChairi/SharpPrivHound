# Security and Authorization

SharpPrivHound performs local configuration, access, credential, and privilege checks. Run it only on systems you own or are explicitly authorized to assess.

## Credential Safety

- Credential validation is optional and disabled with `-NoCredTest`.
- Extracted values should be handled as sensitive data.
- Do not publish generated JSON files containing credential or password properties.
- Review logs and findings before sharing scan output.

## Failure and Partial Results

Collectors can fail independently due to permissions, unsupported features, or OS differences. The engine records collector failures as diagnostics and continues where possible.

Graph export validates node and edge structure before writing. Invalid exports are rejected rather than written as a malformed result.
