# Gmail Fetcher - Phish Detector

A React app that uses Google OAuth to log in users and fetch all their Gmail messages using the Gmail API.

## Setup Instructions

### 1. Get Google Cloud Credentials

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select an existing one
3. Enable the **Gmail API**
4. Go to **APIs & Services > Credentials**
5. Create **OAuth 2.0 Client ID**:
   - Application type: **Web application**
   - Add authorized JavaScript origins: `http://localhost:5173`
   - Add authorized redirect URIs: `http://localhost:5173`
6. Create an **API Key** (restrict it to Gmail API for security)
7. Copy your **Client ID** and **API Key**

### 2. Configure the App

1. Open `src/App.jsx`
2. Replace these values at the top:
   ```javascript
   const CLIENT_ID = 'YOUR_CLIENT_ID.apps.googleusercontent.com'
   const API_KEY = 'YOUR_API_KEY'
   ```

### 3. Install Dependencies

```powershell
cd backend
npm install
```

### 4. Run the App

```powershell
npm run dev
```

Open http://localhost:5173 in your browser.

## Features

- **Google OAuth Login**: Users sign in with their Google account
- **Fetch All Gmail**: Retrieves all messages from the user's Gmail inbox
- **Display User Info**: Shows logged-in user's name, email, and profile picture
- **Email List**: Displays all fetched emails with subject, sender, date, and snippet

## Security Notes

- The app uses `gmail.readonly` scope - it can only read emails, not send or delete
- Never commit your actual Client ID or API Key to public repositories
- Use environment variables in production

## How It Works

1. User clicks "Sign in with Google"
2. Google OAuth popup appears for authorization
3. After login, user's email and profile are displayed
4. Click "Fetch All Gmail Messages" to retrieve emails using Gmail API
5. All emails are fetched with pagination and displayed in a list

## Gmail API Limits

- Free tier: 1 billion quota units per day
- Each message.list call: 5 units
- Each message.get call: 5 units
- Fetching 1000 emails ≈ 5000 units (well within limits)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the ESLint configuration

If you are developing a production application, we recommend using TypeScript with type-aware lint rules enabled. Check out the [TS template](https://github.com/vitejs/vite/tree/main/packages/create-vite/template-react-ts) for information on how to integrate TypeScript and [`typescript-eslint`](https://typescript-eslint.io) in your project.
