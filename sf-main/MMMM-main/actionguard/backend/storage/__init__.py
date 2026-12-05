"""SQLite persistence: the connection pool, the schema and one repository per table group.

Nothing outside this package writes SQL. Every statement is a static string with ``?`` parameters: no SQL is
assembled from runtime values.
"""
