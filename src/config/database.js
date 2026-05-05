import mongoose from "mongoose";
import config from "../config/config.js";



async function connectDB() {
    await mongoose.connect(config.MONGODB_URI);
    console.log("Connected to MongoDB");
}


export default connectDB;
