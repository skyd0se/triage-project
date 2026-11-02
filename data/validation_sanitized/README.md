# Sanitized Validation Dataset

This directory contains sanitized copies of the validation runs.

Original source: `data/validation/`

Sanitization:
- Removed the target host from `request_url`.
- Preserved URL paths and query parameters, including validation IDs.
- Replaced the manifest `base_url` with `<LAB_TARGET>`.
- Replaced the absolute scenario-file path with a repository-relative path.
- Preserved ground-truth labels and request-result values.

The original, unsanitized files remain in `data/validation/` and
must not be committed to a public repository.

These records originate from the controlled self-built lab.
