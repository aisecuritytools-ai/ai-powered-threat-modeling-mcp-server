"""Batch Utilities — generic batch add/update/delete helper functions.

Provides reusable batch operations for tool modules that manage
collections of items (components, threats, mitigations, etc.).
"""

from typing import Dict, List, Any, Callable, Optional
from pydantic import BaseModel


async def batch_add(
    items: List[Dict[str, Any]],
    store: Dict[str, Any],
    model_class: type,
    id_field: str = "id",
) -> str:
    """Add multiple items to a store in one operation.

    Args:
        items: List of dictionaries with item data
        store: The global dictionary to add items to
        model_class: Pydantic model class for validation
        id_field: Name of the ID field

    Returns:
        Summary of added items
    """
    added = []
    errors = []

    for item_data in items:
        item_id = item_data.get(id_field)
        if not item_id:
            errors.append(f"Missing '{id_field}' in item: {item_data}")
            continue

        if item_id in store:
            errors.append(f"'{item_id}' already exists (skipped)")
            continue

        try:
            item = model_class(**item_data)
            store[item_id] = item
            added.append(item_id)
        except Exception as e:
            errors.append(f"'{item_id}': {str(e)}")

    result = f"✅ Added {len(added)} items"
    if added:
        result += f": {', '.join(added)}"
    if errors:
        result += f"\n\n⚠️ Errors ({len(errors)}):\n"
        for err in errors:
            result += f"- {err}\n"

    return result


async def batch_update(
    updates: List[Dict[str, Any]],
    store: Dict[str, Any],
    id_field: str = "id",
) -> str:
    """Update multiple items in a store.

    Args:
        updates: List of dictionaries with update data (must include id)
        store: The global dictionary containing items
        id_field: Name of the ID field

    Returns:
        Summary of updated items
    """
    updated = []
    errors = []

    for update_data in updates:
        item_id = update_data.get(id_field)
        if not item_id:
            errors.append(f"Missing '{id_field}' in update: {update_data}")
            continue

        if item_id not in store:
            errors.append(f"'{item_id}' not found (skipped)")
            continue

        try:
            item = store[item_id]
            for key, value in update_data.items():
                if key != id_field and value is not None and hasattr(item, key):
                    setattr(item, key, value)
            store[item_id] = item
            updated.append(item_id)
        except Exception as e:
            errors.append(f"'{item_id}': {str(e)}")

    result = f"✅ Updated {len(updated)} items"
    if updated:
        result += f": {', '.join(updated)}"
    if errors:
        result += f"\n\n⚠️ Errors ({len(errors)}):\n"
        for err in errors:
            result += f"- {err}\n"

    return result


async def batch_delete(
    ids: List[str],
    store: Dict[str, Any],
) -> str:
    """Delete multiple items from a store.

    Args:
        ids: List of item IDs to delete
        store: The global dictionary containing items

    Returns:
        Summary of deleted items
    """
    deleted = []
    not_found = []

    for item_id in ids:
        if item_id in store:
            del store[item_id]
            deleted.append(item_id)
        else:
            not_found.append(item_id)

    result = f"✅ Deleted {len(deleted)} items"
    if deleted:
        result += f": {', '.join(deleted)}"
    if not_found:
        result += f"\n⚠️ Not found: {', '.join(not_found)}"

    result += f"\nRemaining: {len(store)}"
    return result
