
import hashlib


def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_integrity(original_hash, current_hash):

    if original_hash == current_hash:
        return True

    return False
