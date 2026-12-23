from crypto.asymmetric.ecc_service import ECC_CURVES, EccService

from .base_tab import AsymmetricTab


class EccTab(AsymmetricTab):
    UI_FILE = "ecc_tab.ui"
    PARAMS = ECC_CURVES
    NAME = "ECC"

    def do_generate(self, param):
        return EccService.generate_key_pair(param)

    def do_load_private(self, pem):
        private_key = EccService.load_private_key(pem)
        return private_key, private_key.public_key()

    def do_load_public(self, pem):
        return EccService.load_public_key(pem)

    def to_pem(self, key):
        return EccService.to_pem(key)

    def service(self):
        return EccService
