import mongoose from "mongoose";

const sessionmodel = new mongoose.Schema({
    user:{
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: [true, "User is required"]
    },
    refreshTokenHash:{
        type: String,
        required: [true, "Refresh token is required"]
    },
    ip:{
        type: String,
        required: [true, "IP address is required"]

    },
    userAgent:{
        type: String,
        required: [true, "User agent is required"]
    },
    revoked:{
        type: Boolean,
        default: false
    },

    
},{
    timestamps: true    
});

const SessionModel = mongoose.model("Session", sessionmodel);

export default SessionModel;