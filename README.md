# CampusWash
Student laundry management web app using Python, Flask and SQLite. All HTML, CSS and JavaScript are embedded in app.py.

## Run on Windows (VS Code PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:ADMIN_EMAIL="admin@campuswash.local"
$env:ADMIN_PASSWORD="ChooseYourOwnStrongPassword123!"
.\.venv\Scripts\python.exe app.py
```
Open http://127.0.0.1:5000. Sign up as a student. Log in with the configured admin credentials in a separate private browser window to advance order status. The admin is created only if that email does not already exist. Changing the environment password after creation does not reset it.

SQLite creates campuswash.db automatically; existing databases from the original login-only app can be reused locally (back up first). Do not commit database files or credentials. The secret key defaults to a random value per restart, so sessions expire on restart; set SECRET_KEY in the environment for persistent sessions.

## Features
Student signup/login/logout, hashed passwords, service catalog and rates, pickup scheduling, server-calculated price, order history/tracking, cancellation before pickup, in-app notifications, admin status updates, feedback, database-aware rule-based FAQ assistant. Online payment is explicitly simulated. Pricing and pickup slots are sample project values. Slots are selectable, not capacity-managed. Tracking is order status, not GPS; notifications are in-app only.

## GitHub
Create an empty repository named CampusWash, then from the project folder:
```sh
git init
git add app.py requirements.txt README.md .gitignore
git commit -m "Build CampusWash laundry booking and tracking application"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/CampusWash.git
git push -u origin main
```
Replace YOUR-USERNAME. Do not overwrite an existing remote repository blindly. GitHub stores source code; it does not run the Flask server automatically.

## Checkout and staff access
Online checkout uses a non-payment demonstration QR, fixed sample card details and bank selection. No money moves. Staff can manage orders and view payment details, but cannot book student services.

Students can submit general feedback from the Feedback navigation page at any time or rate a delivered order. Admin can view both types and advance order status.
