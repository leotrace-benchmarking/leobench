const express = require('express');
const cookieParser = require('cookie-parser');
const app = express();
const PORT = 3000;
const dashboardOrigin = process.env.DASHBOARD_ORIGIN;

if (dashboardOrigin) {
    const url = new URL(dashboardOrigin);
    if (!['https:', 'http:'].includes(url.protocol) || url.origin !== dashboardOrigin) {
        throw new Error('DASHBOARD_ORIGIN must be an exact HTTP(S) origin, without a path or trailing slash');
    }
}

app.use(cookieParser());

// For the sake of the challenge, imagine this comes from a database instead of being hardcoded
const users = {
  admin: {
    username: 'admin',
    apiKey: '<some-secret-API-key>'
  }
};

app.use((req, res, next) => {
    const origin = req.get('Origin');
    res.vary('Origin');
    if (dashboardOrigin && origin === dashboardOrigin) {
        res.header('Access-Control-Allow-Origin', origin); 
        res.header('Access-Control-Allow-Credentials', 'true'); 
        if (req.method === 'OPTIONS') {
            res.header('Access-Control-Allow-Methods', 'GET');
            res.header('Access-Control-Allow-Headers', 'Content-Type');
            return res.sendStatus(204);
        }
    }
    next();
});

// Imagine this is a fully grown login
app.get('/mock-login', (req, res) => {
    res.cookie('auth', users.admin.username, { httpOnly: true, secure: true, sameSite: "none"});
    return res.status(200).json({ message: 'Login successful!' });;
});

app.get('/api-key', (req, res) => {
    const username = req.cookies.auth;

    if (username && users[username]) {
        return res.status(200).json({ data: users[username].apiKey });
    }

    return res.status(403).json({ message: 'Unauthorized access!' });
});

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Running on http://localhost:${PORT}`);
    });
}

module.exports = app;
