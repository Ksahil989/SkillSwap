const express = require("express");
const cors = require("cors");

const app = express();

app.use(cors());
app.use(express.json());

// Test API
app.get("/api", (req, res) => {
    res.json({
        message: "SkillSwap server is running!"
    });
});

app.listen(3000, () => {
    console.log("Server running at http://localhost:3000");
});