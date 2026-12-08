"""Static source pairs. The Python, HTTP, and SQL shown here are never executed."""

from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.scan import scan_project
from aidefender.source import scan_source

RULE = "SRC.PY.HTTP_INPUT_IN_SQL"


class PythonSqlTests(unittest.TestCase):
    def assert_sites(self, source):
        code = dedent(source).lstrip("\n")
        expected = [line for line, text in enumerate(code.splitlines(), 1) if "# report" in text]
        findings = [item for item in scan_source("fixture.py", code) if item.rule == RULE]
        self.assertEqual(sorted(item.line for item in findings), expected)
        self.assertTrue(all(item.severity == "high" for item in findings))
        self.assertNotIn("fixture-only-query-marker", repr(findings))

    def test_sqlite_follows_local_values_and_keeps_bound_values_separate(self):
        self.assert_sites("""
            from flask import request as inbound
            from sqlite3 import connect as open_db
            database = open_db(':memory:')

            def search():
                term = inbound.args.get('search').strip()
                statement = f"SELECT label FROM fixture WHERE key = '{term}' AND extra = ?"
                database.execute(statement, ('fixture-only-query-marker',))  # report
                database.execute('SELECT label FROM fixture WHERE key = ?', (term,))

            def lookup():
                with open_db(':memory:') as db:
                    cursor = db.cursor()
                    raw = inbound.get_json()['search']
                    statement = "SELECT label FROM fixture WHERE name = '{}'".format(raw)
                    cursor.execute(statement)  # report
                    cursor.executemany('INSERT INTO fixture VALUES (?)', [(raw,)])
                    cursor.executescript(inbound.form['migration'])  # report
        """)

    def test_scope_and_overwrite_controls(self):
        self.assert_sites("""
            import sqlite3
            from flask import request as incoming
            db = sqlite3.connect(':memory:')

            def ordinary_request(incoming):
                db.execute(incoming.args['q'])

            def ordinary_database(db):
                db.execute(incoming.args['q'])

            def both_arms(choice):
                if choice:
                    sql = 'SELECT label FROM fixture'
                else:
                    sql = 'SELECT label FROM fixture ORDER BY ' + incoming.args['sort']
                db.execute(sql)  # report
                sql = 'SELECT label FROM fixture ORDER BY label'
                db.execute(sql)

            def returning_arm(choice):
                if choice:
                    sql = incoming.args['q']
                    return
                sql = 'SELECT label FROM fixture'
                db.execute(sql)

            def allowlisted_identifier():
                term = incoming.args['sort']
                order = {'name': 'name', 'date': 'created'}.get(term, 'created')
                db.execute('SELECT name FROM fixture ORDER BY ' + order)

            def local_binding_order():
                from flask import request
                data = request.args['q']
                request = local_fixture_request()
                db.execute(data)  # report
                db.execute(request.args['q'])

            def custom_driver():
                custom = sqlite3.connect(':memory:', factory=OtherRecorder)
                custom.execute(incoming.args['q'])

            class Container:
                class_database = sqlite3.connect(':memory:')

                def normal_lookup(self):
                    class_database.execute(incoming.args['q'])
                    db.execute(incoming.args['q'])  # report
        """)

    def test_django_and_sqlalchemy_receive_text_not_bound_parameters(self):
        self.assert_sites("""
            from django.db import connection as db, connections as aliases
            import django.http as http
            from flask import request
            import sqlalchemy as sa
            from sqlalchemy.orm import Session

            def django_view(incoming: http.HttpRequest):
                with db.cursor() as cursor:
                    cursor.execute(sql='SELECT label FROM fixture ORDER BY ' + incoming.GET['sort'])  # report
                aliases['default'].cursor().execute('SELECT label FROM fixture WHERE key = %s', [incoming.POST['key']])

            def sqlalchemy_view():
                engine = sa.create_engine('sqlite://')
                term = request.values['search']
                with engine.begin() as conn:
                    statement = sa.text('SELECT label FROM fixture ORDER BY ' + term)
                    conn.execute(statement.bindparams(other='fixture'))  # report
                    prepared = sa.text('SELECT label FROM fixture WHERE key = :key').bindparams(key=term)
                    conn.execute(prepared)
                    conn.exec_driver_sql('SELECT label FROM fixture ORDER BY ' + term)  # report
                with Session(engine) as session:
                    session.execute(sa.text('SELECT label FROM fixture ORDER BY ' + term))  # report
        """)

    def test_async_request_provenance(self):
        self.assert_sites("""
            from fastapi import Request
            from sqlalchemy.ext.asyncio import create_async_engine
            engine = create_async_engine('sqlite+aiosqlite://')

            async def route(incoming: Request):
                fields = await incoming.json()
                async with engine.connect() as conn:
                    await conn.exec_driver_sql('SELECT label FROM fixture ORDER BY ' + fields['sort'])  # report
                    await conn.exec_driver_sql('SELECT label FROM fixture WHERE key = ?', (fields['key'],))
        """)

    def test_project_scan_surfaces_the_rule_through_its_normal_entry_point(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(dedent("""
                from flask import request
                import sqlite3

                def search():
                    db = sqlite3.connect(':memory:')
                    return db.execute(request.args['query'])
            """), encoding="utf-8")
            result = scan_project(root)
            self.assertEqual([(item.path, item.severity, item.rule) for item in result.findings],
                             [("app.py", "high", RULE)])
