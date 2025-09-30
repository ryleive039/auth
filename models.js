const db = require("./db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const JWT_SECRET = process.env.JWT_SECRET;


const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Get user by email
    const [user] = await db.query(`SELECT * FROM users WHERE email = ?`, [email]);

    // Check if user exists
    if (!user) {
      return res.status(401).json({ status: false, message: "Invalid Email or Password" });
    }

    // Check password
    const validPass = await bcrypt.compare(password, user.password);
    if (!validPass) {
      return res.status(401).json({ status: false, message: "Invalid Email or Password" });
    }

    // Create JWT token
    const payload = { email: user.email, isOnboarded: user.isOnboarded };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });

    // Set cookie
    res.cookie("token", token, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      maxAge: 60 * 60 * 1000,
    });

    // Send success response
    res.json({
      status: true,
      message: "Login Successful!",
      isOnboarded: user.isOnboarded,
      userName: user.firstName || user.email,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ status: false, message: "Server Error" });
  }
};




const logout = async (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    secure: true,
    sameSite: "strict"
  })

  res.json({ status: true, message: "Logout Successfull" });
}

const changePass = async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ status: false, message: "Unauthorized" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const [user] = await db.query("SELECT password FROM users WHERE email = ?", [decoded.email]);
    if (!user) return res.json({ status: false, message: "User not found" });

    const validPass = await bcrypt.compare(currentPassword, user.password);
    if (!validPass) return res.json({ status: false, message: "Current password invalid!" });

    const hashedNewPass = await bcrypt.hash(newPassword, 10);
    await db.query("UPDATE users SET password = ? WHERE email = ?", [hashedNewPass, decoded.email]);

    res.json({ status: true, message: "Password changed successfully!" });
  } catch (err) {
    console.error("Change password error:", err);
    res.status(500).json({ status: false, message: "Server error" });
  }
};

const forgotPass = async (req, res) => {
  try {
    const { email, memo, newPass } = req.body;
    const [user] = await db.query("SELECT memo FROM users WHERE email = ?", [email]);

    if (!user) return res.json({ status: false, message: "No user found" });
    if (user.memo !== memo) return res.json({ status: false, message: "Invalid memo!" });

    const hashedNewPass = await bcrypt.hash(newPass, 10);
    await db.query("UPDATE users SET password = ? WHERE email = ?", [hashedNewPass, email]);

    res.json({ status: true, message: "Password reset successful!" });
  } catch (err) {
    console.error("Forgot password error:", err);
    res.status(500).json({ status: false, message: "Server error" });
  }
};

const changeProfile = async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ status: false, message: "Unauthorized" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const { firstName, middleName, lastName, memo } = req.body;

    await db.query(
      "UPDATE users SET firstName = ?, middleName = ?, lastName = ?, memo = ? WHERE email = ?",
      [firstName, middleName, lastName, memo, decoded.email]
    );

    res.json({ status: true, message: "Profile updated successfully!" });
  } catch (err) {
    console.error("Change profile error:", err);
    res.status(500).json({ status: false, message: "Server error" });
  }
};

const getCookies = async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ message: "Unauthorized" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const [user] = await db.query("SELECT * FROM users WHERE email = ?", [decoded.email]);

    res.json({
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      memo: user.memo,
    });
  } catch (err) {
    console.error("Get cookies error:", err);
    res.status(401).json({ message: "Invalid or expired token" });
  }
};


const onBoarding = async (req, res) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ message: "Unauthorized" });

    const decoded = jwt.verify(token, JWT_SECRET);
    const { firstName, middleName, lastName, memo } = req.body;

    if (!firstName || !lastName) {
      return res.status(400).json({ message: "First and last name are required" });
    }

    await db.query(
      "UPDATE users SET firstName = ?, middleName = ?, lastName = ?, memo = ?, isOnboarded = TRUE WHERE email = ?",
      [firstName, middleName || null, lastName, memo || null, decoded.email]
    );

    res.json({ status: true, message: "Onboarding completed!" });
  } catch (err) {
    console.error("Onboarding error:", err);
    res.status(401).json({ message: "Invalid token" });
  }
};

const gLogin = async (req, res) => {
  const { email, token: sessionToken } = req.body;
  console.log(sessionToken);

  try {
    const googleRes = await axios.get(
      `https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=${sessionToken}`
    );

    const verifiedEmail = googleRes.data.email;

    if (verifiedEmail !== email) {
      return res.status(401).json({ error: "Invalid token or email mismatch" });
    }

    const result = await db.query(`SELECT * FROM users WHERE email = ?`, [email]);
    const user = result[0];

    if(result.length === 0) {
      await db.query(`INSERT INTO users(email, password) VALUES(?,"Logged in using Google")`, [email]);
    }

    const payload = { email: verifiedEmail };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });

    res.cookie("token", token, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      maxAge: 60 * 60 * 1000,
    });

    return res.json({ status: true, email: verifiedEmail });
  } catch (err) {
    console.error(err);
    return res.status(401).json({ error: "Token verification failed" });
  }
};

const register = async (req, res) => {
  const { email, password } = req.body;

  const results = await db.query(`SELECT * FROM users`);
  const user = results[0];

  if (email === user.email) {
    console.log("Email already existed!");
    return res.json({ status: false, message: "Email already existed!" });
  }

  const hashedPass = await bcrypt.hash(password, 10);

  await db.query(
    `
    INSERT INTO users(email, password) 
    VALUES(?,?)`,
    [email, hashedPass]
  );

  return res.json({ status: true, message: "User registered successfully!" });
};


module.exports = { login, logout, changePass, forgotPass, changeProfile, getCookies, onBoarding , gLogin, register };