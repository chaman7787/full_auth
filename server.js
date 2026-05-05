import app from "./src/app.js";
import connectDB from "./src/config/database.js";
import cookieParser from "cookie-parser";


connectDB();

app.use(cookieParser());

app.listen(3000, () => {
    console.log("Server is running on port 3000");
    
});
