# Test fixtures

These JSON files are **hand-written** to match the response shapes in each
vendor's public API documentation. They are not recordings of live traffic, and
the values in them are made up. They exist so the test suite runs offline with
no API keys.

If a vendor changes its response format, the tests here will still pass, so
re-check against a live response before trusting a release (see NOTES.md).
