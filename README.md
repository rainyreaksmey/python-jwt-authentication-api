# Python Flask JWT Banking API

A beginner-friendly Flask and SQLite REST API demonstrating:

- Secure password hashing
- Login with a JWT access token
- Bearer-token authorization
- Protected GET account listings
- Protected GET transaction listings
- Customer data isolation
- Administrator-only authorization
- Postman testing

This project is designed as the follow-up to a basic Python banking API
tutorial.

## Project endpoints

| Method | Endpoint | Access | Purpose |
| --- | --- | --- | --- |
| GET | / | Public | API overview |
| GET | /api/health | Public | Health check |
| POST | /api/auth/login | Public | Login and receive a JWT |
| GET | /api/me | JWT | Get the logged-in user |
| GET | /api/accounts | JWT | List authorized accounts |
| GET | /api/transactions | JWT | List authorized transactions |
| GET | /api/admin/users | Admin JWT | List users |

## Demo users

These credentials are for local learning only.

| Username | Password | Role |
| --- | --- | --- |
| rainy | RainyDemo123! | Customer |
| sokha | SokhaDemo123! | Customer |
| admin | AdminDemo123! | Administrator |

Passwords are stored as hashes in SQLite, never as plain text.

## Run on macOS or Linux

From the project directory:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    cp .env.example .env
    python app.py

The API runs at:

    http://127.0.0.1:5000

If port 5000 is already in use (on macOS, AirPlay Receiver uses it), run
`flask --app app run --port 5001` instead and change the port in the examples.

The SQLite database is created and seeded automatically the first time the
application starts.

## Run on Windows PowerShell

    py -m venv .venv
    .venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    Copy-Item .env.example .env
    python app.py

## Test with curl

### 1. Login

    curl -X POST http://127.0.0.1:5000/api/auth/login \
      -H "Content-Type: application/json" \
      -d '{"username":"rainy","password":"RainyDemo123!"}'

Copy the access_token from the JSON response.

### 2. Store the token on macOS or Linux

    export ACCESS_TOKEN="paste-token-here"

### 3. Get the logged-in user

    curl http://127.0.0.1:5000/api/me \
      -H "Authorization: Bearer $ACCESS_TOKEN"

### 4. List authorized accounts

    curl http://127.0.0.1:5000/api/accounts \
      -H "Authorization: Bearer $ACCESS_TOKEN"

The rainy customer receives only ACC-1001 and ACC-1002. The account belonging
to sokha is not returned.

### 5. List authorized transactions

    curl "http://127.0.0.1:5000/api/transactions?limit=20" \
      -H "Authorization: Bearer $ACCESS_TOKEN"

Filter by one account:

    curl "http://127.0.0.1:5000/api/transactions?account_number=ACC-1001" \
      -H "Authorization: Bearer $ACCESS_TOKEN"

### 6. Test an unauthorized request

    curl http://127.0.0.1:5000/api/accounts

The API returns HTTP 401 because the Bearer token is missing.

### 7. Test administrator authorization

Login with the admin demo user, use its access token, and request:

    curl http://127.0.0.1:5000/api/admin/users \
      -H "Authorization: Bearer $ACCESS_TOKEN"

A customer token receives HTTP 403 on this endpoint.

## Test with Postman

Import:

    postman/Python_Flask_JWT_Banking_API.postman_collection.json

Run Login - Rainy first. Its test script automatically stores the returned JWT
in the collection variable named access_token. The protected requests then use
that token automatically.

## Run the automated test suite

Stop the development server, then run:

    python -m unittest discover -s tests -v

The tests verify:

- Successful and failed login
- Unknown usernames take the same login path as real ones
- Bad input returns 400 instead of crashing
- JWT requirement
- Current-user lookup
- Customer account isolation
- Customer transaction isolation
- Customer 403 response
- Administrator access

## Security notes

- Replace JWT_SECRET_KEY before deploying.
- Never commit the real .env file.
- Use HTTPS in production.
- Keep access tokens short-lived.
- This educational project does not include refresh tokens, logout
  blocklisting, rate limiting, or account registration.
- Never use the demo credentials in a real system.
# python-jwt-authentication-api
