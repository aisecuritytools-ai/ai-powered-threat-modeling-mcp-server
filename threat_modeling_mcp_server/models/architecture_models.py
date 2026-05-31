"""Architecture data models — components, connections, data stores."""

from typing import Optional, List
from pydantic import BaseModel, Field
from .models import ComponentType


class Component(BaseModel):
    """A system component in the architecture."""
    id: str
    name: str
    type: ComponentType
    description: str = ""
    technology: Optional[str] = None
    exposed_externally: bool = False
    authentication_required: bool = True
    trust_zone: Optional[str] = None


class Connection(BaseModel):
    """A connection between two components."""
    id: str
    source_id: str
    target_id: str
    protocol: str = "HTTPS"
    encrypted: bool = True
    authentication: Optional[str] = None
    description: str = ""


class DataStore(BaseModel):
    """A data store in the architecture."""
    id: str
    name: str
    type: str = "database"  # database, file_system, cache, object_storage
    encrypted_at_rest: bool = True
    data_classification: str = "internal"
    backup_enabled: bool = True
    description: str = ""
