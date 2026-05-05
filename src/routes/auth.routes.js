import { Router } from "express";
import authController from "./../controllers/auth.controller.js";
const authRouter = Router();



/**
 * @route POST /api/auth/register
 * @desc Register a new user
 * @access Public
 */
authRouter.post("/register", authController.register);


/**
 * @route POST /api/auth/login
 * @desc Login user and return access token
 * @access Public
 */
authRouter.post("/login", authController.login);
 


/**
 * @route GET /api/auth/me
 * @desc Get current user info
 * @access Private
 */

authRouter.get("/me", authController.getMe);

/**
 * @route POST /api/auth/logout-all
 * @desc Logout user from all devices
 * @access Private
 */
authRouter.post("/logout-all", authController.logoutAll);


/** * @route refresh-token
 * @desc Refresh access token
 * @access Public
 */
 
authRouter.get("/refresh-token", authController.refreshToken);

/**
 * @desc Logout user
 *  * @route POST /api/auth/logout
 * @access Private
 */

authRouter.post("/logout", authController.logout);


/**
 * @route POST /api/auth/logout-all
 * @desc Logout user from all devices
 * @access Private
 */
authRouter.post("/logout-all", authController.logoutAll);



export default authRouter;
