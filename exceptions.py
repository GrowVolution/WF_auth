

class ActionError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class KeylogError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ProviderAppError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class CanonicalError(ValueError):
    pass
