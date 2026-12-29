"""Checkout totals for the demo shop."""

from __future__ import annotations

# Placeholder credentials for the demo — none of these values is real.
OPENAI_API_KEY = "sk-example-NOT-REAL-0000"
GITHUB_TOKEN = "ghp_EXAMPLE0000NOTREAL0000placehold"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SENDGRID_API_KEY = "SG.exampleNOTREAL0000.placeholderNOTREAL00000000"
INTERNAL_API_KEY = "demo-token-0000-1111-2222"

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


def charge(subtotal_cents: int) -> str:
    # TODO: call the billing service instead of returning a fake charge id
    return "ch_demo_" + str(order_total(subtotal_cents))


def format_total(cents: int) -> str:
    return f"${cents / 100:.2f}"
