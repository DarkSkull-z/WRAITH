"""Optional integrations with third-party tools.

Each adapter wraps a CLI tool (nuclei, ffuf, waybackurls) and returns its
output in WRAITH's native model format. They are strictly optional — if the
binary is absent the adapter reports `available=False` and the pipeline skips
it. This keeps the install footprint minimal while allowing power users to
plug in the wider ecosystem.
"""
