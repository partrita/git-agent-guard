"""Checkout totals for the demo shop (baseline)."""

from __future__ import annotations

TAX_RATE = 0.1
FREE_SHIPPING_THRESHOLD_CENTS = 5000
SHIPPING_CENTS = 350


def order_total(subtotal_cents: int) -> int:
    """Return the order total in cents including tax and shipping."""
    if subtotal_cents <= 0:
        raise ValueError("subtotal must be positive")
    tax = round(subtotal_cents * TAX_RATE)
    shipping = 0 if subtotal_cents >= FREE_SHIPPING_THRESHOLD_CENTS else SHIPPING_CENTS
    return subtotal_cents + tax + shipping


def format_total(cents: int) -> str:
    return f"${cents / 100:.2f}"
