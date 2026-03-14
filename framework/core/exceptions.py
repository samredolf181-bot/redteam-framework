"""
RedTeam Framework - Custom Exceptions
"""


class FrameworkError(Exception):
    """Base framework exception."""
    pass


class ModuleError(FrameworkError):
    """Raised for module-level errors."""
    pass


class ModuleNotFoundError(ModuleError):
    """Raised when a module cannot be located."""
    pass


class ModuleLoadError(ModuleError):
    """Raised when a module fails to load."""
    pass


class ModuleExecutionError(ModuleError):
    """Raised when a module fails during execution."""
    pass


class OptionValidationError(ModuleError):
    """Raised when required options are missing or invalid."""

    def __init__(self, option_name: str, message: str = ""):
        self.option_name = option_name
        super().__init__(message or f"Invalid or missing option: {option_name}")


class ToolNotInstalledError(FrameworkError):
    """Raised when a required tool binary is not found on PATH."""

    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        super().__init__(f"Tool not installed or not on PATH: {tool_name}")


class WorkflowError(FrameworkError):
    """Raised for workflow-level errors."""
    pass


class SchedulerError(FrameworkError):
    """Raised for scheduler-level errors."""
    pass


class RegistryError(FrameworkError):
    """Raised for tool registry errors."""
    pass


class DatabaseError(FrameworkError):
    """Raised for database-level errors."""
    pass


class APIError(FrameworkError):
    """Raised for API-level errors."""
    pass


class InstallerError(FrameworkError):
    """Raised when the installer encounters a problem."""
    pass
