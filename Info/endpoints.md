Current endpoints

All routes are under /api. Rate-limited means the auth policy: 10 requests per minute per IP, returning 429 after that.

Auth (AuthController, route api/auth)
Method	        Route	        Auth	        Rate limited	        Request body	Success response
POST	/api/auth/register	    Anonymous	    Yes	                    email, password	201 with id, email
POST	/api/auth/login	        Anonymous	    Yes	                    email, password	200 with access and refresh tokens
POST	/api/auth/refresh	    Anonymous	    Yes	                    refreshToken	200 with a new token pair
POST	/api/auth/logout	    Anonymous	    No	                    refreshToken	204
POST	/api/auth/logout-all	Bearer token	No	                    none	        204
GET	    /api/auth/me	        Bearer token	No	                    none	        200 with id, email, role

Headers: 
Key - Authorization
Value - Bearer <accessToken>"

curl -k https://localhost:5001/api/auth/me \
  -H "Authorization: Bearer <accessToken>"

Admin (AdminController, route api/admin)
Method	Route	            Auth	                        Success response
GET	    /api/admin/ping	    Bearer token with role Admin	200 with a message



The flow
1. Register: the password is hashed (PBKDF2, random salt) and stored. The plain password is never saved.
2. Login: you send email and password. The server checks the hash, and if it matches, returns both tokens.
3. Calling the API: you send the access token in the header (Authorization: Bearer <token>). The server checks the signature, issuer, audience, and expiry. No database lookup is needed, which is what makes JWTs fast.
4. Access token expires (after 15 minutes): the API returns 401. Instead of making you type your password again, the client sends the refresh token to /refresh and gets a brand-new access token plus a new refresh token.
5. Logout: the refresh token is revoked in the database, so it can't produce new access tokens.




Why have refresh tokens at all?

A JWT can't be taken back once issued. The server validates it purely by its signature, so if one leaks, it works until it expires. That creates a trade-off:

Long-lived access token: convenient, but a stolen token is dangerous for a long time.
Short-lived access token alone: safe, but users would have to log in every 15 minutes.

Refresh tokens resolve this. The access token that travels with every request is short-lived, so a leak has a small window. The long-lived credential (the refresh token) is used rarely, only against one endpoint, and it lives in the database where it can be revoked at any time.

Rotation and theft detection:
Each refresh token is single-use. When you call /refresh:
1.The old token is marked revoked and points to its replacement.
2.You get a new access token and a new refresh token.

If a token that was already used shows up again, the server assumes someone copied it. Either the thief or the real user holds a stale token, and the server can't tell which, so it revokes all of that user's active refresh tokens. Everyone, including the thief, must log in again with the password.

Other protections in the system
-Same error for bad email and bad password, plus a dummy hash check for unknown emails, so attackers can't discover which emails are registered.
-Lockout: 5 failed attempts locks the account for 15 minutes.
-Rate limiting: 10 requests per minute per IP on register, login, and refresh.
-Roles: the access token carries a role claim, and /api/admin/ping requires Admin.
-Hashed refresh tokens: a database leak doesn't expose usable tokens.

What it doesn't do:
Logging out doesn't kill an access token that's already been issued. It stays valid for up to 15 minutes. That's the standard trade-off of stateless JWTs, and it's why the lifetime is kept short.

A typical client keeps the access token in memory, stores the refresh token somewhere safer, and automatically calls /refresh when it gets a 401, then retries the original request.






