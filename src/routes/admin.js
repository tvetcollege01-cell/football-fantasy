const express = require('express');
const router = express.Router();
const pool = require('../db');
const adminAuth = require('../middleware/adminAuth');

// All routes below require administrator authentication
router.use(adminAuth);

// Dashboard statistics
router.get('/dashboard', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT
                (SELECT COUNT(*) FROM app_users) AS total_users,
                (SELECT COUNT(*) FROM players) AS total_players,
                (SELECT COUNT(*) FROM contests) AS total_contests,
                (SELECT COUNT(*) FROM payment_requests
                 WHERE status = 'pending') AS pending_requests
        `);

        res.json({
            status: 'success',
            admin: req.admin.username,
            statistics: result.rows[0]
        });

    } catch (error) {
        console.error('Dashboard error:', error);

        res.status(500).json({
            status: 'error',
            message: 'Could not load dashboard statistics'
        });
    }
});

// Admin user management: search and pagination
router.get('/users', async (req, res) => {
    try {
        const search = typeof req.query.search === 'string'
            ? req.query.search.trim().slice(0, 100)
            : '';

        const requestedLimit = Number.parseInt(req.query.limit, 10);
        const requestedOffset = Number.parseInt(req.query.offset, 10);

        const limit = Number.isInteger(requestedLimit)
            ? Math.min(Math.max(requestedLimit, 1), 100)
            : 20;

        const offset = Number.isInteger(requestedOffset)
            ? Math.min(Math.max(requestedOffset, 0), 1000000)
            : 0;

        const searchPattern = search ? `%${search}%` : null;

        const countResult = await pool.query(
            `SELECT COUNT(*) AS total
             FROM app_users
             WHERE ($1::text IS NULL
                OR username ILIKE $1
                OR full_name ILIKE $1)`,
            [searchPattern]
        );

        const usersResult = await pool.query(
            `SELECT id, telegram_id, username, full_name, created_at
             FROM app_users
             WHERE ($1::text IS NULL
                OR username ILIKE $1
                OR full_name ILIKE $1)
             ORDER BY created_at DESC
             LIMIT $2 OFFSET $3`,
            [searchPattern, limit, offset]
        );

        res.json({
            status: 'success',
            total: Number(countResult.rows[0].total),
            limit,
            offset,
            users: usersResult.rows
        });

    } catch (error) {
        console.error('User management error:', error);

        res.status(500).json({
            status: 'error',
            message: 'Could not load users'
        });
    }
});

module.exports = router;
