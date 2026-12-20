"""Pydantic models for Cribl API data structures.

This module provides type-safe models for collector sources (SavedJobs).
"""

from .collectors import (
    CollectorConf,
    GenericCollectorConf,
    SavedJobCollection,
    SavedJobItem,
    filter_collector_jobs,
    parse_saved_job,
    serialize_saved_job,
)

__all__ = [
    "CollectorConf",
    "GenericCollectorConf",
    "SavedJobCollection",
    "SavedJobItem",
    "filter_collector_jobs",
    "parse_saved_job",
    "serialize_saved_job",
]
