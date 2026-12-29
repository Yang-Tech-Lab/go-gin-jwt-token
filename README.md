# go-gin-jwt-token

A small, readable example of JWT authentication for a Go REST API built with [Gin](https://github.com/gin-gonic/gin) and [golang-jwt](https://github.com/golang-jwt/jwt).

It is written for learners: every security decision is visible in the code instead of hidden inside a framework.

## Features

- `POST /login` — verifies credentials and returns a signed JWT (HS256, 24h expiry)
- `GET /profile` — protected route behind JWT middleware
- Signing algorithm pinned to HS256; issuer and expiry validated on every request
- Signing secret read from the `JWT_SECRET` environment variable — the server refuses to start without it
- Tests covering the login → protected-route flow and rejection of missing tokens
- GitHub Actions CI on every push

## Run it

```bash
export JWT_SECRET='replace-with-a-long-random-secret'
go run .
```

Log in with the demonstration credentials:

```bash
curl -X POST http://localhost:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"demo","password":"demo-password"}'
```

Use the returned `token` on protected routes:

```bash
curl http://localhost:8080/profile -H 'Authorization: Bearer <token>'
```

## Test

```bash
go test ./...
```

## Security notes

- The `demo` / `demo-password` check in `loginHandler` is a placeholder. Replace it with your database lookup and password-hash verification (e.g. bcrypt) before any production use.
- Use a long, random `JWT_SECRET` and keep it out of source control.
- Tokens are stateless and cannot be revoked before expiry; keep the TTL short for sensitive applications.

## Project layout

```
main.go        routes and login handler
auth/jwt.go    token issuing and validation middleware
main_test.go   end-to-end auth tests
```

## Development & acknowledgments

Built during my backend study journey with assistance from AI tools (OpenAI Codex CLI and Google Gemini). AI provided code generation and architectural guidance; environment configuration, dependency debugging, RESTful API testing and deployment workflows were manually managed and validated.

## License

[MIT](LICENSE)
