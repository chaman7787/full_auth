import User from "../models/usermodel.js";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import config from "../config/config.js";
import SessionModel from "../models/session.model.js";




/**
 * @desc Register a new user
 * @route POST /api/auth/register
 * @access Public
 * 
 */

export const register = async (req, res) => {
    try {
        const { username, email, password } = req.body;
        // Check if user already exists
        const existingUser = await User.findOne({
            $or: [{ email }, { username }]
        });
        if (existingUser) {
            return res.status(400).json({ message: "User already exists" });
        }

        const hashedPassword = crypto.createHash("sha256").update(password).digest("hex");
        // Create new user
        const newUser = new User({ username, email, password: hashedPassword });


        await newUser.save();

         const refreshToken = jwt.sign({ id: newUser._id }, config.JWT_SECRET, { expiresIn: "7d" });


         const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

         const session = new SessionModel({
            user: newUser._id,
            refreshTokenHash,
            ip: req.ip,
            userAgent: req.headers["user-agent"],
         });

         await session.save();

        const accessToken = jwt.sign({ id: newUser._id }, config.JWT_SECRET, { expiresIn: "15m" });

       

        res.cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });

        res.status(201).json({ message: "User registered successfully", newUser: { id: newUser._id, username: newUser.username, email: newUser.email }, accessToken });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: "Server error" });
    }
};


/**
 * @desc Login user and generate tokens
 * @route POST /api/auth/login
 * @access Public
 * 
 */
export const login = async (req,res)=>{
    try{
        const {email,password} = req.body;
        const user = await User.findOne({email});
        if(!user){
            return res.status(400).json({message:"Invalid credentials"});
        }
        const hashedPassword = crypto.createHash("sha256").update(password).digest("hex");
        if(user.password !== hashedPassword){
            return res.status(400).json({message:"Invalid credentials"});
        }
        const refreshToken = jwt.sign({id:user._id}, config.JWT_SECRET, {expiresIn:"7d"});

        const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

        const session = await SessionModel.create({
            user: user._id,
            refreshTokenHash,
            ip: req.ip,
            userAgent: req.headers["user-agent"],
        });

        const accessToken = jwt.sign({id:user._id, session: session._id }, config.JWT_SECRET, {expiresIn:"15m"});


        res.cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });

        res.status(200).json({message:"Logged in successfully", user:{id:user._id, username:user.username, email:user.email}, accessToken});

    } 

    catch(error){
        console.error(error);
        res.status(500).json({message:"Server error"});
    }
}


/**
    * @desc get-me endpoint to test authentication
    * @route GET /api/auth/me
    * @access Private
 * 
 */

export const getMe = async (req,res)=>{
    try {
        const user = await User.findById(req.user.id).select("-password");
        if(!user){
            return res.status(404).json({message:"User not found"});
        }
        res.status(200).json({user});
    } catch (error) {
        console.error(error);
        res.status(500).json({message:"Server error"});

    }
}


/** 
 * @desc refresh-token endpoint to refresh access token
 * @route POST /api/auth/refresh-token
 * @access Public
 * 
 */

export async function refreshToken(req, res) {
    try {
         const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({
            message: "Refresh token not found"
        })
    }

    const decoded = jwt.verify(refreshToken, config.JWT_SECRET)

    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

    const session = await SessionModel.findOne({
        refreshTokenHash,
        revoked: false
    })

    if (!session) {
        return res.status(401).json({
            message: "Invalid refresh token"
        })
    }


    const accessToken = jwt.sign({
        id: decoded.id
    }, config.JWT_SECRET,
        {
            expiresIn: "15m"
        }
    )

    const newRefreshToken = jwt.sign({
        id: decoded.id
    }, config.JWT_SECRET,
        {
            expiresIn: "7d"
        }
    )

    const newRefreshTokenHash = crypto.createHash("sha256").update(newRefreshToken).digest("hex");

    session.refreshTokenHash = newRefreshTokenHash;
    await session.save();

    res.cookie("refreshToken", newRefreshToken, {
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
    })

    res.status(200).json({
        message: "Access token refreshed successfully",
        accessToken
    })
       
        
    }catch(error){
        console.error(error);
        res.status(500).json({message:"Server error"});

    }
}


/**
 * logout endpoint to revoke refresh token
 * @route POST /api/auth/logout
 * @access Private
 */
export  const logout = async (req, res) =>{
    try{
        const refreshToken = req.cookies.refreshToken;
        if(!refreshToken){
            return res.status(401).json({message:"No refresh token provided"});
        }

        const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

        const session = await SessionModel.findOne({refreshTokenHash, revoked: false});
        if(!session){
            return res.status(401).json({message:"Invalid refresh token"});
        }
        session.revoked = true;
        await session.save();

        res.clearCookie("refreshToken", {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
        }); 

        res.status(200).json({message:"Logged out successfully"});

    }catch(error){
        console.error(error);
        res.status(500).json({message:"Server error"});
    }

}

/**
 * logout all devices endpoint to revoke all refresh tokens for a user  
 * @route POST /api/auth/logout-all
 * @access Private
 */
export const logoutAll = async (req, res) =>{
    try{
        const refreshToken = req.cookies.refreshToken;
        if(!refreshToken){
            return res.status(401).json({message:"No refresh token provided"});
        }

        const decoded = jwt.verify(refreshToken, config.JWT_SECRET);
        await SessionModel.updateMany({user: decoded.id, revoked: false}, {revoked: true});

        res.clearCookie("refreshToken", {
            httpOnly: true,
            secure: true,
            sameSite: "strict",
        });

        res.status(200).json({message:"Logged out of all devices successfully"});
    }catch(error){
        console.error(error);
        res.status(500).json({message:"Server error"});
    }
}



export default { register, getMe, refreshToken, logout, logoutAll,login };    





