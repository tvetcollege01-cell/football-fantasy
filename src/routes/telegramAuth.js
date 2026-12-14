
const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const pool = require('../db');

const router = express.Router();

function verifyTelegramInitData(initData) {
    const botToken = process.env.TELEGRAM_BOT_TOKEN;

    if (!botToken || !initData) {
        return null;
    }

    try {
        const params = new URLSearchParams(initData);
        const receivedHash = params.get('hash');

        if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
            return null;
        }

        params.delete('hash');

        const authDate = Number(params.get('auth_date'));

        if (!Number.isFinite(authDate) ||
            Math.floor(Date.now() / 1000) - authDate > 86400 ||
            authDate > Math.floor(Date.now() / 1000) + 60) {
            return null;
        }

        const dataCheckString = [...params.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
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
            return null;
        }

        const userData = JSON.parse(params.get('user') || 'null');

        if (!userData || !Number.isSafeInteger(userData.id) ||
            userData.id <= 0) {
            return null;
        }

        return userData;
    } catch (error) {
        return null;
    }
}

router.post('/auth', async (req, res) => {
    try {
        const telegramUser = verifyTelegramInitData(req.body.initData);

        if (!telegramUser) {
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
        console.error('Telegram authentication error:', error.message);

        return res.status(500).json({
            status: 'error',
            message: 'Authentication failed'
        });
    }
});

module.exports = router;

