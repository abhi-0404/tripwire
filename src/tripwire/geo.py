"""Tiny static geography tables shared by the data generator and the prefilter.

Only public, generic facts live here (city coordinates, ISP prefixes). Nothing
in this module knows about fraud campaigns or ground truth.
"""

from __future__ import annotations

import math
from typing import NamedTuple


class City(NamedTuple):
    country: str
    lat: float
    lon: float


CITIES: dict[str, City] = {
    # Home cities
    "Mumbai": City("IN", 19.07, 72.88),
    "Delhi": City("IN", 28.61, 77.21),
    "Bengaluru": City("IN", 12.97, 77.59),
    "Chennai": City("IN", 13.08, 80.27),
    "Hyderabad": City("IN", 17.39, 78.48),
    "Pune": City("IN", 18.52, 73.86),
    "Kolkata": City("IN", 22.57, 88.36),
    "London": City("GB", 51.51, -0.13),
    "Manchester": City("GB", 53.48, -2.24),
    "New York": City("US", 40.71, -74.01),
    "Chicago": City("US", 41.88, -87.63),
    "San Francisco": City("US", 37.77, -122.42),
    "Singapore": City("SG", 1.35, 103.82),
    "Dubai": City("AE", 25.20, 55.27),
    "Sydney": City("AU", -33.87, 151.21),
    "Toronto": City("CA", 43.65, -79.38),
    # Travel-only cities
    "Paris": City("FR", 48.86, 2.35),
    "Frankfurt": City("DE", 50.11, 8.68),
    "Bangkok": City("TH", 13.76, 100.50),
    "Tokyo": City("JP", 35.68, 139.69),
    "Goa": City("IN", 15.30, 74.12),
    "Jaipur": City("IN", 26.91, 75.79),
    "Los Angeles": City("US", 34.05, -118.24),
    "Edinburgh": City("GB", 55.95, -3.19),
    # Cities that proxy and VPN exit nodes geolocate to
    "Bucharest": City("RO", 44.43, 26.10),
    "Amsterdam": City("NL", 52.37, 4.90),
    "Lagos": City("NG", 6.52, 3.38),
    "Kyiv": City("UA", 50.45, 30.52),
    "Moscow": City("RU", 55.76, 37.62),
    "Sao Paulo": City("BR", -23.55, -46.63),
    "Jakarta": City("ID", -6.21, 106.85),
    "Hanoi": City("VN", 21.03, 105.85),
    "Istanbul": City("TR", 41.01, 28.98),
}

# Weighted by repetition: most customers are in India.
HOME_CITIES: list[str] = (
    ["Mumbai"] * 5
    + ["Delhi"] * 5
    + ["Bengaluru"] * 5
    + ["Chennai"] * 3
    + ["Hyderabad"] * 3
    + ["Pune"] * 3
    + ["Kolkata"] * 2
    + ["London"] * 2
    + ["Manchester"]
    + ["New York"] * 2
    + ["Chicago"]
    + ["San Francisco"]
    + ["Singapore"]
    + ["Dubai"]
    + ["Sydney"]
    + ["Toronto"]
)

TRAVEL_CITIES: list[str] = [
    "Paris", "Frankfurt", "Bangkok", "Tokyo", "Goa", "Jaipur",
    "Los Angeles", "Edinburgh", "London", "Singapore", "Dubai", "New York",
    "Mumbai", "Delhi", "Sydney", "Toronto",
]

ATTACK_CITIES: list[str] = [
    "Bucharest", "Amsterdam", "Lagos", "Kyiv", "Moscow",
    "Sao Paulo", "Jakarta", "Hanoi", "Istanbul",
]

# Residential ISPs per country: (ASN, two-octet IP prefix).
ISPS: dict[str, list[tuple[str, str]]] = {
    "IN": [("AS55836", "49.36"), ("AS24560", "106.51"), ("AS9829", "117.99")],
    "GB": [("AS2856", "81.152"), ("AS5089", "82.12")],
    "US": [("AS7922", "73.158"), ("AS701", "71.190"), ("AS7018", "99.88")],
    "SG": [("AS4657", "116.88")],
    "AE": [("AS5384", "86.96")],
    "AU": [("AS1221", "101.178")],
    "CA": [("AS577", "70.50")],
    "FR": [("AS3215", "90.12")],
    "DE": [("AS3320", "84.130")],
    "TH": [("AS45758", "171.96")],
    "JP": [("AS2516", "126.66")],
}


def distance_km(city_a: str, city_b: str) -> float | None:
    """Great-circle distance between two known cities, or None if unknown."""
    a = CITIES.get(city_a)
    b = CITIES.get(city_b)
    if a is None or b is None:
        return None
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dphi = p2 - p1
    dlmb = math.radians(b.lon - a.lon)
    h = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlmb / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))
