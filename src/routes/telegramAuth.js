const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const pool = require('../db');

const router = express.Router();

function verifyTelegramInitData(initData) {
    const botToken = process.env.TELEGRAM_BOT_TOKEN;

    if (!botToken) {
        return { userData: null, reason: 'BOT_TOKEN_MISSING' };
    }

    if (!initData) {
        return { userData: null, reason: 'INIT_DATA_MISSING' };
    }

    try {
        const params = new URLSearchParams(initData);
        const receivedHash = params.get('hash');

        if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
            return { userData: null, reason: 'HASH_MISSING_OR_INVALID' };
        }

        params.delete('hash');

        const authDate = Number(params.get('auth_date'));
        const now = Math.floor(Date.now() / 1000);

        if (!Number.isFinite(authDate) || authDate <= 0) {
            return { userData: null, reason: 'AUTH_DATE_INVALID' };
        }

        if (now - authDate > 86400) {
            return { userData: null, reason: 'AUTH_DATA_EXPIRED' };
        }

        if (authDate > now + 60) {
            return { userData: null, reason: 'AUTH_DATE_IN_FUTURE' };
        }

        const dataCheckString = [...params.entries()]
            .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
            .map(([key, value]) => `${key}=${value}`)
            .join('\n');

        const secretKey = crypto
            .createHmac('sha256', 'WebAppData')
            .update(botToken)
            .digest();

        const calculatedHash = crypto
            .createHmac('sha256', secretKey)
            .update(dataCheckString)
            .digest();

        const suppliedHash = Buffer.from(receivedHash, 'hex');

        if (calculatedHash.length !== suppliedHash.length ||
            !crypto.timingSafeEqual(calculatedHash, suppliedHash)) {
            return { userData: null, reason: 'SIGNATURE_MISMATCH' };
        }

        const userData = JSON.parse(params.get('user') || 'null');

        if (!userData || !Number.isSafeInteger(userData.id) ||
            userData.id <= 0) {
            return { userData: null, reason: 'TELEGRAM_USER_INVALID' };
        }

        return { userData, reason: null };

    } catch (error) {
        return { userData: null, reason: 'VERIFICATION_EXCEPTION' };
    }
}

router.post('/auth', async (req, res) => {
    try {
        const verification = verifyTelegramInitData(req.body?.initData);
        const telegramUser = verification.userData;

        if (!telegramUser) {
            console.warn(
                'Telegram authentication rejected:',
                verification.reason
            );

            return res.status(401).json({
                status: 'error',
                message: 'Invalid or expired Telegram authentication'
            });
        }

        const fullName = [
            telegramUser.first_name,
            telegramUser.last_name
        ].filter(Boolean).join(' ');

        const client = await pool.connect();

        let user;

        try {
            await client.query('BEGIN');

            const result = await client.query(
                `INSERT INTO app_users
                    (telegram_id, username, full_name)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (telegram_id)
                 DO UPDATE SET
                    username = EXCLUDED.username,
                    full_name = EXCLUDED.full_name
                 RETURNING id, telegram_id, username, full_name`,
                [
                    String(telegramUser.id),
                    telegramUser.username || null,
                    fullName || null
                ]
            );

            user = result.rows[0];

            await client.query(
                `INSERT INTO wallet_accounts (user_id, balance)
                 VALUES ($1, 0)
                 ON CONFLICT (user_id) DO NOTHING`,
                [user.id]
            );

            await client.query('COMMIT');

        } catch (error) {
            await client.query('ROLLBACK');
            throw error;

        } finally {
            client.release();
        }

        if (!process.env.JWT_SECRET) {
            throw new Error('JWT_SECRET is not configured');
        }

        const token = jwt.sign(
            {
                id: user.id,
                telegram_id: user.telegram_id,
                role: 'user'
            },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );

        return res.json({
            status: 'success',
            message: 'Telegram authentication successful',
            token,
            user
        });

    } catch (error) {
        console.error('Telegram authentication error details:', {type: error?.constructor?.name || typeof error, name: error?.name || null, message: error?.message || (typeof error === 'string' ? error : null), code: error?.code || null, keys: error && typeof error === 'object' ? Object.keys(error) : []});

        return res.status(500).json({
            status: 'error',
            message: 'Authentication failed'
        });
    }
});

module.exports = router;
