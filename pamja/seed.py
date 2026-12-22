"""Seed demo data for Pamja. Run: python seed.py"""
import sqlite3
from datetime import datetime

from werkzeug.security import generate_password_hash

from app import DB_PATH, init_db, now

init_db()
db = sqlite3.connect(DB_PATH)
db.row_factory = sqlite3.Row


def add_user(username, full_name, password, is_admin=0):
    cur = db.execute(
        "INSERT INTO users (username, full_name, password_hash, is_admin, created_at) VALUES (?,?,?,?,?)",
        (username, full_name, generate_password_hash(password), is_admin, now()),
    )
    return cur.lastrowid


def add_group(name, slug, description, gtype, private, owner_id, join_code=None):
    cur = db.execute(
        """INSERT INTO groups (name, slug, description, group_type, is_private, owner_id, join_code, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (name, slug, description, gtype, private, owner_id, join_code, now()),
    )
    return cur.lastrowid


def add_member(group_id, user_id, role):
    db.execute(
        "INSERT OR IGNORE INTO group_members (group_id, user_id, role, joined_at) VALUES (?,?,?,?)",
        (group_id, user_id, role, now()),
    )


try:
    # Users (demo password for all: "password123")
    ardit = add_user("ardit", "Ardit Hoxha", "password123", is_admin=1)
    ensar = add_user("ensar", "Ensar Morina", "password123")
    lea = add_user("lea", "Lea Krasniqi", "password123")
    gjorgji = add_user("gjorgji", "Gjorgji Tase", "password123")

    # Grupet
    school = add_group(
        "Klasa 7-A — Shkolla \"Asim Vokshi\"", "klasa-7-a",
        "Grup privat i klasës. Mësuesi ngarko videot e detyrave, nxënësit i shikojnë.",
        "school", 1, gjorgji, "SKOLL7A",
    )
    uni = add_group(
        "Fakulteti i Informatikës — Universiteti i Tiranës", "uni-informatike",
        "Ligjërata dhe materiale studimore për studentët e informatikës.",
        "university", 1, ardit, "UNITIR1",
    )
    community = add_group(
        "Klubi i Alpinizmit Shqiptar", "klubi-alpinizmit",
        "Grup publik për dashamirët e alpinizmit — ndani videot e shtegtimeve!",
        "community", 0, ensar,
    )

    add_member(school, gjorgji, "owner")
    add_member(school, lea, "teacher")
    add_member(school, ardit, "member")
    add_member(school, ensar, "member")

    add_member(uni, ardit, "owner")
    add_member(uni, ensar, "member")
    add_member(uni, lea, "member")

    add_member(community, ensar, "owner")
    add_member(community, gjorgji, "member")

    # Interest groups (managed centrally by moderators)
    db.execute("UPDATE users SET is_moderator = 1 WHERE username = 'ardit'")
    music = db.execute(
        "INSERT INTO interests (name, slug, description, icon, created_by, created_at) VALUES (?,?,?,?,?,?)",
        ("Muzika shqiptare", "muzika-shqiptare", "Video nga koncertet, klipet dhe interpretimet më të mira shqiptare.", "🎵", ardit, now()),
    ).lastrowid
    cuisine = db.execute(
        "INSERT INTO interests (name, slug, description, icon, created_by, created_at) VALUES (?,?,?,?,?,?)",
        ("Kuzhina shqiptare", "kuzhina-shqiptare", "Receta, restorante dhe tradita kuzhinare shqiptare.", "🍲", ardit, now()),
    ).lastrowid
    sports = db.execute(
        "INSERT INTO interests (name, slug, description, icon, created_by, created_at) VALUES (?,?,?,?,?,?)",
        ("Sporti", "sporti", "Futboll, basketboll, alpinizëm dhe të tjera — ndani momentet më të mira!", "⚽", ardit, now()),
    ).lastrowid

    # Some members already joined the interests
    add_member(music, lea, "member")
    add_member(music, ensar, "member")
    add_member(cuisine, gjorgji, "member")
    add_member(sports, ardit, "member")
    add_member(sports, lea, "member")

    db.commit()
    print("Të dhënat demo u krijuan. Hyrje demo: përdoruesi 'ardit' / fjalëkalimi 'password123'")
    print("Përdorues të tjerë demo: ensar, lea, gjorgji (i njëjti fjalëkalim)")
except sqlite3.IntegrityError as e:
    print(f"Seed u anashkalua (të dhënat ekzistojnë?): {e}")
finally:
    db.close()