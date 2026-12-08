# Aptech Smart Attendance (Scheme 33)

## Run locally
    py -m pip install -r requirements.txt
    py -m uvicorn app:app --host 0.0.0.0 --port 8000
Open http://YOUR-PC-IP:8000 (see ipconfig). Add data: Courses, Staff, Batches, Students.

## Deploy
    git init
    git add .
    git commit -m "first"
    git branch -M main
    git remote add origin YOUR-REPO-URL
    git push -u origin main
Import the repo in Vercel and add every variable from .env under Environment Variables.
.env is ignored by Git and must stay that way.

## Test on your phone (local)
1. Phone and PC must be on the same WiFi.
2. Run `run.bat` (or the uvicorn command above). It prints `Open on phone: http://192.168.x.x:8000`.
3. Allow Python through Windows Firewall (private network) when asked.
4. Generate QR on the PC, scan with the phone camera, log in as student, tick the box and Mark.
The QR automatically uses your PC's WiFi IP, even if you opened the site as localhost.
Behind ngrok or another tunnel, set `PUBLIC_URL=https://your-tunnel-url` in .env.
