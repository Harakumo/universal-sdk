"""usdk: a Phase 0 prototype of the Universal SDK.

One content-addressed store per machine holds npm and PyPI packages. Every file is
saved once, under the SHA-256 hash of its bytes, and projects get APFS clones or hard
links into the store instead of their own copies.
"""

__version__ = "0.1.0"
