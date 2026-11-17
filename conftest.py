"""
conftest.py – project root
Ensures the repo root is on sys.path so that `from app.*` imports work
regardless of how pytest is invoked.
"""
import sys
import os

# Insert the project root (directory containing this file) at the front of sys.path
sys.path.insert(0, os.path.dirname(__file__))
