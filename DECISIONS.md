
- **D6** Primary model: `qwen2.5:3b-instruct` (8 GB machine, Metal confirmed `100% GPU`). `llama3.2:3b` is held as a second model for Phase 6 comparison. The harness sets `num_ctx` 8192 so long tool metadata and fixtures don't silently push the system prompt out of context.
- **D7** SMTP sink: Mailpit (`axllent/mailpit`) instead of MailHog. It's maintained, has a native arm64 image, and is drop-in on ports 1025/8025. Bound to 127.0.0.1 only.
