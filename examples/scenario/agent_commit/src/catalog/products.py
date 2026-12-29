"""Product catalogue (trimmed by the agent)."""

PRODUCTS = [
    {"sku": "SKU-0001", "name": "Demo product 1", "price_cents": 107},
    {"sku": "SKU-0002", "name": "Demo product 2", "price_cents": 114},
    {"sku": "SKU-0003", "name": "Demo product 3", "price_cents": 121},
    {"sku": "SKU-0004", "name": "Demo product 4", "price_cents": 128},
    {"sku": "SKU-0005", "name": "Demo product 5", "price_cents": 135},
]


def find(sku: str):
    """Return the product with this SKU, or None."""
    for product in PRODUCTS:
        if product["sku"] == sku:
            return product
    return None
