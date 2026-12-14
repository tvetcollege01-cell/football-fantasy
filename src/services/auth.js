const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

function hashPassword(password) {
    return bcrypt.hash(password, 12);
}

function verifyPassword(password, hash) {
    return bcrypt.compare(password, hash);
}

function createToken(admin) {
    if (!process.env.JWT_SECRET) {
        throw new Error('JWT_SECRET is not configured');
    }

    return jwt.sign(
        {
            id: admin.id,
            username: admin.username
        },
        process.env.JWT_SECRET,
        { expiresIn: '8h' }
    );
}

module.exports = {
    hashPassword,
    verifyPassword,
    createToken
};
