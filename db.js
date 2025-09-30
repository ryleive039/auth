const mysql = require("serverless-mysql");
const bcrypt = require("bcryptjs");

const db = mysql({
  config: {
    host: "localhost",
    database: "system",
    user:"root",
    password: "",
    port: 3306,
  },
});



module.exports = db;