
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cookieParser = require('cookie-parser');

const app = express();

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser())
app.set("view engine", "ejs");

const secretkey = "nishan@&^%";

let users = [];

app.get('/', (request, response) => {
    response.render('login', { msg: '' });
});

app.post('/login', async (request, response) => {
    const { username, password } = request.body;

    const user = users.find(u => u.username == username);
    if (!user) {
        response.render("login", { msg: "invalid credentials" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
        response.render("login", { msg: "invalid credentials" });
    }

    const token = jwt.sign(
        {
            username: user.username
        },
        secretkey,
        {
            expiresIn: "1h"
        }
    );
    response.cookie("token", token);

    response.redirect("/profile")
});

//middleware
function verifyToken(request, response, next) {
    const { token } = request.cookies;
    if (!token) {
        return redirect('/');
    }
    try {
        const decoded = jwt.verify(
            token,
            secretkey
        );

        request.user = decoded;
        next();
    } catch (e) {
        return response.send("Invalid Token");
    }
}

app.get('/register', (request, response) => {
    response.render('signup');
});

app.post("/register", async (request, response) => {
    const { username, password } = request.body;

    const encrypted_password = await bcrypt.hash(password, 10);

    users.push({
        "username": username,
        "password": encrypted_password
    });

    response.redirect("/");
});

app.get("/homepage", verifyToken, (request, response) => {
    response.render("home", { user: request.user });
});

app.get('/profile', verifyToken, (request, response) => {
    response.render("profile", { user: request.user });
});

app.listen(5000, () => {
    console.log('Running');
});
