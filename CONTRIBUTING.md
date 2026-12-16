# Contributing to envguard

Thanks for considering contributing to `envguard`!

## Development Setup

`envguard` has **zero runtime and dev dependencies**. All you need is Node.js `>= 18.19.0`.

```bash
# Run the full test suite
npm test

# Run CLI locally
node ./bin/envguard.js --help
```

## Guidelines

- Keep `envguard` **zero-dependency** (use Node.js built-ins only).
- Add unit tests in `test/` for every new rule, validator type, or CLI option.
- Never commit real credentials or tokens in test fixtures; construct synthetic patterns dynamically in tests.
- Ensure `node ./bin/envguard.js scan --cwd ./src` exits with code `0` before opening a PR.
