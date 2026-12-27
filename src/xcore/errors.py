"""错误类型与退出码映射（设计 §3.4）。"""
EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2
EXIT_VALIDATION = 3
EXIT_NOT_FOUND = 4
EXIT_PARTIAL = 5


class XCoreError(Exception):
    exit_code = EXIT_RUNTIME
    code = "RUNTIME_ERROR"

    def __init__(self, message, code=None, detail=None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.detail = detail or {}


class UsageError(XCoreError):
    exit_code = EXIT_USAGE
    code = "USAGE_ERROR"


class ValidationError(XCoreError):
    exit_code = EXIT_VALIDATION
    code = "VALIDATION_ERROR"


class NotFoundError(XCoreError):
    exit_code = EXIT_NOT_FOUND
    code = "NOT_FOUND"


class RuntimeFailure(XCoreError):
    exit_code = EXIT_RUNTIME
    code = "RUNTIME_ERROR"
