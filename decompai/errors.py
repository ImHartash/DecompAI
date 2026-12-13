"""User-facing errors shared by services and storage backends."""


class UpdateError(ValueError):
    """An actionable error without credentials or server response bodies."""


class ArtifactStorageError(OSError):
    """A saved run cannot accept a new artifact in its original store."""
