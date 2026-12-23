from crypto.asymmetric.rsa_core import RSA_KEY_SIZES, RsaPrivateKey, RsaPublicKey, RsaService

from .base_tab import AsymmetricTab


class RsaTab(AsymmetricTab):
    UI_FILE = "rsa_tab.ui"
    PARAMS = RSA_KEY_SIZES
    NAME = "RSA"

    def do_generate(self, param):
        return RsaService.generate_key_pair(param)

    def do_load_private(self, pem):
        private_key = RsaPrivateKey.from_pem(pem)
        return private_key, private_key.public_key()

    def do_load_public(self, pem):
        return RsaPublicKey.from_pem(pem)

    def to_pem(self, key):
        return key.to_pem()

    def service(self):
        return RsaService
