"""Framework-free error type. main.py turns it into an HTTP response."""


class ServiceError(Exception):
    def __init__(self, status, message):
        super(ServiceError, self).__init__(message)
        self.status = status
        self.message = message
