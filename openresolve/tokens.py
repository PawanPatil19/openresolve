"""Generate a client token and the hash to put in the clients file.

    python -m openresolve.tokens

Prints a new random token (give it to the caller, for example as a CI secret) and the
`token_sha256` line for the client's entry. The server never stores the token itself.
"""
import secrets

from openresolve.services.policy import hash_token


def new_token() -> str:
    return "ors_" + secrets.token_urlsafe(32)


def main() -> None:
    token = new_token()
    print(f"token (give this to the caller; it is not stored anywhere): {token}")
    print(f"clients file entry:  token_sha256: {hash_token(token)}")


if __name__ == "__main__":
    main()
