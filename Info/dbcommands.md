CREATE DATABASE authdb CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER 'authuser'@'localhost' IDENTIFIED BY 'CHANGE_ME';
GRANT ALL PRIVILEGES ON authdb.* TO 'authuser'@'localhost';

Using a dedicated user rather than root is standard practice. 
For production, trim the grant down to what the app needs, 
and run migrations with a separate, more privileged account.