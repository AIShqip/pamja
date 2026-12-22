# Pamja 🎬

Video sharing platform built for Albanian communities — schools, universities,
government institutions, companies and communities can create **private groups**
and share videos that are visible **only to their members**.

## Features (v0.1)

- **User accounts** — register, log in, log out (passwords hashed)
- **Groups (communities)** — create groups of different types (school, university,
  company, government, community)
- **Private groups** — joinable only via an invite code; teachers/owners add members
  directly by username
- **Roles** — `owner` (full control), `teacher` (can upload), `member` (can watch & comment)
- **Video upload** — mp4/webm/ogg/mov/mkv/avi up to 512 MB, stored locally
- **Video page** — HTML5 player, view counter, comments, related videos
- **Access control** — every video and file stream is protected; non-members get 403

## Running

```bash
pip install -r requirements.txt
python seed.py        # optional: demo data
python app.py         # starts on http://127.0.0.1:5000
```

Demo accounts (from `seed.py`): `ardit`, `ensar`, `lea`, `gjorgji` — password `password123`.

## Structure

```
pamja/
├── app.py            # Flask app: models (SQLite), routes, access control
├── seed.py           # demo data
├── pamja.db          # SQLite database (created on first run)
├── uploads/          # uploaded video files
├── templates/        # Jinja2 templates
└── static/css/       # styles
```

## Ideas for next versions

- Video thumbnails & transcoding (ffmpeg)
- Likes/reactions, playlists
- Search & filters
- Email invites, QR-code group joining
- Multi-language UI (Albanian / English)
- Deployment (gunicorn + nginx, or a hosted DB)