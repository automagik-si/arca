"""A test owner: a passkey made fresh for each run, that signs what a node asks its owner to approve."""
import base64, datetime, hashlib, itertools, json, pathlib, secrets, subprocess

SITE = "approve.example.test"
ORIGIN = f"https://{SITE}"


def web64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class Owner:
    def __init__(self, folder: pathlib.Path):
        self.file = folder / "test-owner"
        self.count = itertools.count(1)
        self.credential = web64(secrets.token_bytes(32))
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.file], check=True)
        self.file.chmod(0o600)
        public = subprocess.check_output(["openssl", "ec", "-in", self.file, "-pubout", "-outform", "DER"], stderr=subprocess.DEVNULL)
        self.line = (f'owner namespaces="arca-kernel-approve" rp="{SITE}" origin="{ORIGIN}" alg="ES256" '
                     f'cred="{self.credential}" key="{base64.b64encode(public).decode()}"')

    def approve(self, host, card):
        """The approval of one card, as the page of a real node makes it with a passkey."""
        now = datetime.datetime.now(datetime.timezone.utc)
        moment = lambda at: at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03}Z"
        statement = canonical({"action": card["action"], "target": card["id"], "paramsDigest": card["argsDigest"], "host": host,
                               "nonce": secrets.token_hex(16), "issuedAt": moment(now), "expiresAt": moment(now + datetime.timedelta(minutes=5))})
        challenge = hashlib.sha256(f"arca-kernel-approval/v1\narca-kernel-approve\n{statement}".encode()).digest()
        client = json.dumps({"type": "webauthn.get", "challenge": web64(challenge), "origin": ORIGIN, "crossOrigin": False},
                            separators=(",", ":")).encode()
        # User present and verified, then the counter of this passkey.
        data = hashlib.sha256(SITE.encode()).digest() + b"\x05" + next(self.count).to_bytes(4, "big")
        signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.file], check=True, capture_output=True,
                                   input=data + hashlib.sha256(client).digest()).stdout
        proof = canonical({"v": 1, "kind": "webauthn", "alg": "ES256", "credentialId": self.credential,
                           "authenticatorData": web64(data), "clientDataJSON": web64(client), "signature": web64(signature)})
        return ".".join(base64.b64encode(part.encode()).decode() for part in (statement, proof))
