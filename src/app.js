import { configDotenv } from 'dotenv';
import express from 'express';
import { Pool } from 'pg';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

configDotenv();

const app = express();

// Manual CORS — runs before any routing or other middleware.
// This is intentionally explicit so it survives double-slash redirects
// and other edge cases where the cors() package might not fire in time.
app.use((req, res, next) => {
	const origin = req.headers.origin;
	const allowed = process.env.ALLOWED_ORIGINS
		? process.env.ALLOWED_ORIGINS.split(',').map(o => o.trim())
		: null;

	if (origin) {
		const allow = !allowed || allowed.includes(origin) ? origin : allowed[0];
		res.setHeader('Access-Control-Allow-Origin', allow);
		res.setHeader('Vary', 'Origin');
	} else {
		res.setHeader('Access-Control-Allow-Origin', '*');
	}

	res.setHeader('Access-Control-Allow-Credentials', 'true');
	res.setHeader(
		'Access-Control-Allow-Methods',
		'GET,POST,PUT,PATCH,DELETE,OPTIONS',
	);
	res.setHeader(
		'Access-Control-Allow-Headers',
		'Content-Type,Authorization',
	);

	if (req.method === 'OPTIONS') {
		return res.sendStatus(204);
	}

	// Normalize double-slash URLs (e.g. //api/... → /api/...)
	req.url = req.url.replace(/\/\/+/g, '/');

	next();
});

app.use(express.json());

// ─────────────────────────────────────────────────────────────────────────────
// DATABASE
// ─────────────────────────────────────────────────────────────────────────────

const pool = new Pool(
	process.env.DATABASE_URL
		? { connectionString: process.env.DATABASE_URL }
		: {
				host: process.env.DB_HOST,
				port: process.env.DB_PORT,
				user: process.env.DB_USER,
				password: process.env.DB_PASSWORD,
				database: process.env.DB_NAME,
			},
);

export function requireAuth(req, res, next) {
	const header = req.headers.authorization;
	if (!header?.startsWith('Bearer ')) {
		return res.status(401).json({ success: false, message: 'Unauthorized' });
	}
	const token = header.slice(7);
	try {
		const payload = jwt.verify(token, process.env.JWT_SECRET);
		req.user = payload;
		next();
	} catch {
		res
			.status(401)
			.json({ success: false, message: 'Token invalid or expired' });
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// AUTH ROUTER — /api/auth
// ─────────────────────────────────────────────────────────────────────────────

const authRouter = express.Router();

authRouter.post('/login', async (req, res) => {
	const { username, password } = req.body;
	if (!username || !password) {
		return res
			.status(400)
			.json({ success: false, message: 'Username and password required' });
	}
	if (username !== process.env.ADMIN_USERNAME) {
		return res
			.status(401)
			.json({ success: false, message: 'Invalid credentials' });
	}
	const valid = await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH);
	if (!valid) {
		return res
			.status(401)
			.json({ success: false, message: 'Invalid credentials' });
	}
	const token = jwt.sign(
		{ sub: username, role: 'admin' },
		process.env.JWT_SECRET,
		{ expiresIn: '8h' },
	);
	res.json({
		success: true,
		data: { token, user: { username, role: 'admin' } },
	});
});

authRouter.post('/refresh', requireAuth, (req, res) => {
	const token = jwt.sign(
		{ sub: req.user.sub, role: req.user.role },
		process.env.JWT_SECRET,
		{ expiresIn: '8h' },
	);
	res.json({ success: true, data: { token } });
});

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — institutes
// ─────────────────────────────────────────────────────────────────────────────

const institutesService = {
	async getAll() {
		const { rows } = await pool.query(
			`SELECT * FROM institutes ORDER BY sort_order ASC`,
		);
		return rows;
	},
	async getById(id) {
		const { rows } = await pool.query(
			`SELECT * FROM institutes WHERE id = $1`,
			[id],
		);
		return rows[0] ?? null;
	},
	async create(data) {
		const {
			name,
			short_name,
			description,
			color,
			video_url,
			sort_order,
			is_active,
		} = data;
		const { rows } = await pool.query(
			`INSERT INTO institutes (name, short_name, description, color, video_url, sort_order, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
			[
				name,
				short_name,
				description ?? null,
				color,
				video_url ?? null,
				sort_order ?? 0,
				is_active ?? true,
			],
		);
		return rows[0];
	},
	async update(id, data) {
		const {
			name,
			short_name,
			description,
			color,
			video_url,
			sort_order,
			is_active,
		} = data;
		const { rows } = await pool.query(
			`UPDATE institutes
       SET name=$1, short_name=$2, description=$3, video_url=$4,
           sort_order=$5, is_active=$6, color=$7, updated_at=NOW()
       WHERE id=$8 RETURNING *`,
			[
				name,
				short_name,
				description ?? null,
				video_url ?? null,
				sort_order ?? 0,
				is_active ?? true,
				color,
				id,
			],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM institutes WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — knowledge_fields
// ─────────────────────────────────────────────────────────────────────────────

const knowledgeFieldsService = {
	async getAll(institute_id) {
		const query = institute_id
			? `SELECT * FROM knowledge_fields WHERE institute_id=$1 ORDER BY sort_order ASC`
			: `SELECT * FROM knowledge_fields ORDER BY sort_order ASC`;
		const params = institute_id ? [institute_id] : [];
		const { rows } = await pool.query(query, params);
		return rows;
	},
	async getById(id) {
		const { rows } = await pool.query(
			`SELECT * FROM knowledge_fields WHERE id = $1`,
			[id],
		);
		return rows[0] ?? null;
	},
	async create(data) {
		const { institute_id, code, name, sort_order, is_active } = data;
		const { rows } = await pool.query(
			`INSERT INTO knowledge_fields (institute_id, code, name, sort_order, is_active)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
			[institute_id, code ?? null, name, sort_order ?? 0, is_active ?? true],
		);
		return rows[0];
	},
	async update(id, data) {
		const { institute_id, code, name, sort_order, is_active } = data;
		const { rows } = await pool.query(
			`UPDATE knowledge_fields
       SET institute_id=$1, code=$2, name=$3, sort_order=$4, is_active=$5
       WHERE id=$6 RETURNING *`,
			[
				institute_id,
				code ?? null,
				name,
				sort_order ?? 0,
				is_active ?? true,
				id,
			],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM knowledge_fields WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — specialties
// ─────────────────────────────────────────────────────────────────────────────

const specialtiesService = {
	async getAll({ knowledge_field_id, degree, search } = {}) {
		let query = `SELECT s.*, kf.name AS knowledge_field_name, kf.code AS knowledge_field_code
                 FROM specialties s
                 LEFT JOIN knowledge_fields kf ON kf.id = s.knowledge_field_id
                 WHERE 1=1`;
		const params = [];
		let idx = 1;
		if (knowledge_field_id) {
			query += ` AND s.knowledge_field_id = $${idx++}`;
			params.push(knowledge_field_id);
		}
		if (degree) {
			query += ` AND s.degree = $${idx++}`;
			params.push(degree);
		}
		if (search) {
			query += ` AND LOWER(s.name) LIKE $${idx++}`;
			params.push(`%${search.toLowerCase()}%`);
		}
		query += ` ORDER BY kf.sort_order ASC NULLS LAST, s.sort_order ASC`;
		const { rows } = await pool.query(query, params);
		return rows;
	},
	async getById(id) {
		const { rows } = await pool.query(
			`SELECT * FROM specialties WHERE id = $1`,
			[id],
		);
		return rows[0] ?? null;
	},
	async create(data) {
		const {
			knowledge_field_id,
			code,
			name,
			degree,
			study_years,
			description,
			program_description,
			graduates_count,
			employers_count,
			employment_rate,
			has_budget,
			has_contract,
			is_active,
			sort_order,
		} = data;
		if (!name) throw new Error('name is required');
		if (!degree) throw new Error('degree is required');
		if (!knowledge_field_id) throw new Error('knowledge_field_id is required');
		const { rows } = await pool.query(
			`INSERT INTO specialties
         (knowledge_field_id, code, name, degree, study_years, description,
          program_description, graduates_count, employers_count,
          employment_rate, has_budget, has_contract, is_active, sort_order)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       RETURNING *`,
			[
				knowledge_field_id,
				code ?? null,
				name,
				degree,
				study_years ?? null,
				description ?? null,
				program_description ?? null,
				graduates_count ?? null,
				employers_count ?? null,
				employment_rate ?? null,
				has_budget ?? false,
				has_contract ?? false,
				is_active ?? true,
				sort_order ?? 0,
			],
		);
		return rows[0];
	},
	async update(id, data) {
		const {
			knowledge_field_id,
			code,
			name,
			degree,
			study_years,
			description,
			program_description,
			graduates_count,
			employers_count,
			employment_rate,
			has_budget,
			has_contract,
			is_active,
			sort_order,
		} = data;
		const { rows } = await pool.query(
			`UPDATE specialties
       SET knowledge_field_id=$1, code=$2, name=$3, degree=$4, study_years=$5,
           description=$6, program_description=$7, graduates_count=$8,
           employers_count=$9, employment_rate=$10, has_budget=$11,
           has_contract=$12, is_active=$13, sort_order=$14, updated_at=NOW()
       WHERE id=$15 RETURNING *`,
			[
				knowledge_field_id,
				code ?? null,
				name,
				degree,
				study_years ?? null,
				description ?? null,
				program_description ?? null,
				graduates_count ?? null,
				employers_count ?? null,
				employment_rate ?? null,
				has_budget ?? false,
				has_contract ?? false,
				is_active ?? true,
				sort_order ?? 0,
				id,
			],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM specialties WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — study_forms
// ─────────────────────────────────────────────────────────────────────────────

const studyFormsService = {
	async getAll() {
		const { rows } = await pool.query(`SELECT * FROM study_forms`);
		return rows;
	},
	async getBySpecialty(specialty_id) {
		const { rows } = await pool.query(
			`SELECT sf.*, ssf.has_budget, ssf.tuition_cost
       FROM specialty_study_forms ssf
       JOIN study_forms sf ON sf.id = ssf.study_form_id
       WHERE ssf.specialty_id = $1`,
			[specialty_id],
		);
		return rows;
	},
	async setForSpecialty(specialty_id, forms) {
		await pool.query(
			`DELETE FROM specialty_study_forms WHERE specialty_id = $1`,
			[specialty_id],
		);
		for (const f of forms) {
			await pool.query(
				`INSERT INTO specialty_study_forms (specialty_id, study_form_id, has_budget, tuition_cost)
         VALUES ($1, $2, $3, $4)`,
				[
					specialty_id,
					f.study_form_id,
					f.has_budget ?? false,
					f.tuition_cost ?? null,
				],
			);
		}
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — disciplines
// ─────────────────────────────────────────────────────────────────────────────

const disciplinesService = {
	async getBySpecialty(specialty_id) {
		const { rows } = await pool.query(
			`SELECT * FROM disciplines WHERE specialty_id = $1 ORDER BY sort_order ASC`,
			[specialty_id],
		);
		return rows;
	},
	async create(data) {
		const { specialty_id, name, type, sort_order } = data;
		const { rows } = await pool.query(
			`INSERT INTO disciplines (specialty_id, name, type, sort_order)
       VALUES ($1, $2, $3, $4) RETURNING *`,
			[specialty_id, name, type ?? 'fundamental', sort_order ?? 0],
		);
		return rows[0];
	},
	async update(id, data) {
		const { name, type, sort_order } = data;
		const { rows } = await pool.query(
			`UPDATE disciplines SET name=$1, type=$2, sort_order=$3 WHERE id=$4 RETURNING *`,
			[name, type, sort_order ?? 0, id],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM disciplines WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
	async replaceForSpecialty(specialty_id, disciplines) {
		await pool.query(`DELETE FROM disciplines WHERE specialty_id = $1`, [
			specialty_id,
		]);
		for (let i = 0; i < disciplines.length; i++) {
			const d = disciplines[i];
			await pool.query(
				`INSERT INTO disciplines (specialty_id, name, type, sort_order) VALUES ($1, $2, $3, $4)`,
				[specialty_id, d.name, d.type ?? 'fundamental', i],
			);
		}
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — career_roles
// ─────────────────────────────────────────────────────────────────────────────

const careerRolesService = {
	async getBySpecialty(specialty_id) {
		const { rows } = await pool.query(
			`SELECT * FROM career_roles WHERE specialty_id = $1 ORDER BY sort_number ASC`,
			[specialty_id],
		);
		return rows;
	},
	async create(data) {
		const { specialty_id, title, description, sort_number } = data;
		const { rows } = await pool.query(
			`INSERT INTO career_roles (specialty_id, title, description, sort_number)
       VALUES ($1, $2, $3, $4) RETURNING *`,
			[specialty_id, title, description ?? null, sort_number ?? 0],
		);
		return rows[0];
	},
	async update(id, data) {
		const { title, description, sort_number } = data;
		const { rows } = await pool.query(
			`UPDATE career_roles SET title=$1, description=$2, sort_number=$3 WHERE id=$4 RETURNING *`,
			[title, description ?? null, sort_number ?? 0, id],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM career_roles WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
	async replaceForSpecialty(specialty_id, roles) {
		await pool.query(`DELETE FROM career_roles WHERE specialty_id = $1`, [
			specialty_id,
		]);
		for (let i = 0; i < roles.length; i++) {
			const r = roles[i];
			await pool.query(
				`INSERT INTO career_roles (specialty_id, title, description, sort_number) VALUES ($1, $2, $3, $4)`,
				[specialty_id, r.title, r.description ?? null, i + 1],
			);
		}
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — erasmus_programs
// ─────────────────────────────────────────────────────────────────────────────

const erasmusService = {
	async getBySpecialty(specialty_id) {
		const { rows } = await pool.query(
			`SELECT * FROM erasmus_programs WHERE specialty_id = $1`,
			[specialty_id],
		);
		return rows[0] ?? null;
	},
	async upsert(specialty_id, data) {
		const { title, description, duration_months, is_active } = data;
		const { rows } = await pool.query(
			`INSERT INTO erasmus_programs (specialty_id, title, description, duration_months, is_active)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (specialty_id)
       DO UPDATE SET title=$2, description=$3, duration_months=$4, is_active=$5
       RETURNING *`,
			[
				specialty_id,
				title ?? null,
				description ?? null,
				duration_months ?? null,
				is_active ?? true,
			],
		);
		return rows[0];
	},
	async remove(specialty_id) {
		const { rowCount } = await pool.query(
			`DELETE FROM erasmus_programs WHERE specialty_id = $1`,
			[specialty_id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — companies
// ─────────────────────────────────────────────────────────────────────────────

const companiesService = {
	async getAll(institute_id) {
		const query = institute_id
			? `SELECT * FROM companies WHERE institute_id=$1 ORDER BY sort_order ASC`
			: `SELECT * FROM companies ORDER BY sort_order ASC`;
		const params = institute_id ? [institute_id] : [];
		const { rows } = await pool.query(query, params);
		return rows;
	},
	async getById(id) {
		const { rows } = await pool.query(`SELECT * FROM companies WHERE id = $1`, [
			id,
		]);
		return rows[0] ?? null;
	},
	async create(data) {
		const { institute_id, name, logo_url, website_url, sort_order, is_active } =
			data;
		const { rows } = await pool.query(
			`INSERT INTO companies (institute_id, name, logo_url, website_url, sort_order, is_active)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
			[
				institute_id,
				name,
				logo_url ?? null,
				website_url ?? null,
				sort_order ?? 0,
				is_active ?? true,
			],
		);
		return rows[0];
	},
	async update(id, data) {
		const { institute_id, name, logo_url, website_url, sort_order, is_active } =
			data;
		const { rows } = await pool.query(
			`UPDATE companies
       SET institute_id=$1, name=$2, logo_url=$3, website_url=$4, sort_order=$5, is_active=$6
       WHERE id=$7 RETURNING *`,
			[
				institute_id,
				name,
				logo_url ?? null,
				website_url ?? null,
				sort_order ?? 0,
				is_active ?? true,
				id,
			],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM companies WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// SERVICES — institute_media
// ─────────────────────────────────────────────────────────────────────────────

const mediaService = {
	async getByInstitute(institute_id, type) {
		const query = type
			? `SELECT * FROM institute_media WHERE institute_id=$1 AND type=$2 ORDER BY sort_order ASC`
			: `SELECT * FROM institute_media WHERE institute_id=$1 ORDER BY sort_order ASC`;
		const params = type ? [institute_id, type] : [institute_id];
		const { rows } = await pool.query(query, params);
		return rows;
	},
	async create(data) {
		const { institute_id, type, url, caption, sort_order } = data;
		const { rows } = await pool.query(
			`INSERT INTO institute_media (institute_id, type, url, caption, sort_order)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
			[institute_id, type, url, caption ?? null, sort_order ?? 0],
		);
		return rows[0];
	},
	async update(id, data) {
		const { type, url, caption, sort_order } = data;
		const { rows } = await pool.query(
			`UPDATE institute_media SET type=$1, url=$2, caption=$3, sort_order=$4
       WHERE id=$5 RETURNING *`,
			[type, url, caption ?? null, sort_order ?? 0, id],
		);
		return rows[0] ?? null;
	},
	async remove(id) {
		const { rowCount } = await pool.query(
			`DELETE FROM institute_media WHERE id = $1`,
			[id],
		);
		return rowCount > 0;
	},
};

// ─────────────────────────────────────────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────────────────────────────────────────

const ok = (res, data, status = 200) =>
	res.status(status).json({ success: true, data });
const err = (res, message, status = 500) =>
	res.status(status).json({ success: false, message });
const notFound = res => err(res, 'Not found', 404);

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/institutes
// ─────────────────────────────────────────────────────────────────────────────

const institutesRouter = express.Router();

institutesRouter.get('/', async (req, res) => {
	try {
		ok(res, await institutesService.getAll());
	} catch (e) {
		console.error('GET /institutes', e);
		err(res, e.message);
	}
});
institutesRouter.get('/:id', async (req, res) => {
	try {
		const data = await institutesService.getById(req.params.id);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error('GET /institutes/:id', e);
		err(res, e.message);
	}
});
institutesRouter.post('/', async (req, res) => {
	try {
		ok(res, await institutesService.create(req.body), 201);
	} catch (e) {
		console.error('POST /institutes', e);
		err(res, e.message);
	}
});
institutesRouter.patch('/:id', async (req, res) => {
	try {
		const data = await institutesService.update(req.params.id, req.body);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error('PATCH /institutes/:id', e);
		err(res, e.message);
	}
});
institutesRouter.delete('/:id', async (req, res) => {
	try {
		const removed = await institutesService.remove(req.params.id);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.id });
	} catch (e) {
		console.error('DELETE /institutes/:id', e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/knowledge-fields
// ─────────────────────────────────────────────────────────────────────────────

const knowledgeRouter = express.Router();

knowledgeRouter.get('/', async (req, res) => {
	try {
		ok(res, await knowledgeFieldsService.getAll(req.query.institute_id));
	} catch (e) {
		console.error('GET /knowledge-fields', e);
		err(res, e.message);
	}
});
knowledgeRouter.get('/:id', async (req, res) => {
	try {
		const data = await knowledgeFieldsService.getById(req.params.id);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error('GET /knowledge-fields/:id', e);
		err(res, e.message);
	}
});
knowledgeRouter.post('/', async (req, res) => {
	try {
		ok(res, await knowledgeFieldsService.create(req.body), 201);
	} catch (e) {
		console.error('POST /knowledge-fields', e);
		err(res, e.message);
	}
});
knowledgeRouter.patch('/:id', async (req, res) => {
	try {
		const data = await knowledgeFieldsService.update(req.params.id, req.body);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error('PATCH /knowledge-fields/:id', e);
		err(res, e.message);
	}
});
knowledgeRouter.delete('/:id', async (req, res) => {
	try {
		const removed = await knowledgeFieldsService.remove(req.params.id);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.id });
	} catch (e) {
		console.error('DELETE /knowledge-fields/:id', e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/specialties
// FIX: wrapped disciplines/career_roles saves in try/catch so a related-data
// failure doesn't kill the whole request; also added console.error everywhere
// so the real DB error is finally visible in server logs.
// ─────────────────────────────────────────────────────────────────────────────

const specialtiesRouter = express.Router();

specialtiesRouter.get('/', async (req, res) => {
	try {
		const { knowledge_field_id, degree, search } = req.query;
		ok(
			res,
			await specialtiesService.getAll({ knowledge_field_id, degree, search }),
		);
	} catch (e) {
		console.error('GET /specialties', e);
		err(res, e.message);
	}
});

specialtiesRouter.get('/:id', async (req, res) => {
	try {
		const specialty = await specialtiesService.getById(req.params.id);
		if (!specialty) return notFound(res);
		const [study_forms, disciplines, career_roles, erasmus] = await Promise.all(
			[
				studyFormsService.getBySpecialty(req.params.id),
				disciplinesService.getBySpecialty(req.params.id),
				careerRolesService.getBySpecialty(req.params.id),
				erasmusService.getBySpecialty(req.params.id),
			],
		);
		ok(res, { ...specialty, study_forms, disciplines, career_roles, erasmus });
	} catch (e) {
		console.error('GET /specialties/:id', e);
		err(res, e.message);
	}
});

specialtiesRouter.post('/', async (req, res) => {
	try {
		const {
			study_forms,
			disciplines,
			career_roles,
			erasmus,
			...specialtyData
		} = req.body;

		// Log what we received so missing fields are immediately visible
		console.log('[POST /specialties] body:', JSON.stringify(specialtyData));

		const specialty = await specialtiesService.create(specialtyData);

		// Save related data independently — a failure here won't 500 the whole request
		try {
			if (Array.isArray(study_forms) && study_forms.length)
				await studyFormsService.setForSpecialty(specialty.id, study_forms);
		} catch (e) {
			console.error('study_forms save failed:', e.message);
		}

		try {
			if (Array.isArray(disciplines) && disciplines.length)
				await disciplinesService.replaceForSpecialty(specialty.id, disciplines);
		} catch (e) {
			console.error('disciplines save failed:', e.message);
		}

		try {
			if (Array.isArray(career_roles) && career_roles.length)
				await careerRolesService.replaceForSpecialty(
					specialty.id,
					career_roles,
				);
		} catch (e) {
			console.error('career_roles save failed:', e.message);
		}

		try {
			if (erasmus) await erasmusService.upsert(specialty.id, erasmus);
		} catch (e) {
			console.error('erasmus save failed:', e.message);
		}

		ok(res, specialty, 201);
	} catch (e) {
		console.error('POST /specialties ERROR:', e);
		err(res, e.message);
	}
});

specialtiesRouter.patch('/:id', async (req, res) => {
	try {
		const {
			study_forms,
			disciplines,
			career_roles,
			erasmus,
			...specialtyData
		} = req.body;

		console.log(
			'[PATCH /specialties/:id] body:',
			JSON.stringify(specialtyData),
		);

		const specialty = await specialtiesService.update(
			req.params.id,
			specialtyData,
		);
		if (!specialty) return notFound(res);

		try {
			if (Array.isArray(study_forms))
				await studyFormsService.setForSpecialty(req.params.id, study_forms);
		} catch (e) {
			console.error('study_forms update failed:', e.message);
		}

		try {
			if (Array.isArray(disciplines))
				await disciplinesService.replaceForSpecialty(
					req.params.id,
					disciplines,
				);
		} catch (e) {
			console.error('disciplines update failed:', e.message);
		}

		try {
			if (Array.isArray(career_roles))
				await careerRolesService.replaceForSpecialty(
					req.params.id,
					career_roles,
				);
		} catch (e) {
			console.error('career_roles update failed:', e.message);
		}

		try {
			if (erasmus) await erasmusService.upsert(req.params.id, erasmus);
		} catch (e) {
			console.error('erasmus update failed:', e.message);
		}

		ok(res, specialty);
	} catch (e) {
		console.error('PATCH /specialties/:id ERROR:', e);
		err(res, e.message);
	}
});

specialtiesRouter.delete('/:id', async (req, res) => {
	try {
		const removed = await specialtiesService.remove(req.params.id);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.id });
	} catch (e) {
		console.error('DELETE /specialties/:id', e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/specialties/:id/disciplines
// ─────────────────────────────────────────────────────────────────────────────

const disciplinesRouter = express.Router({ mergeParams: true });

disciplinesRouter.get('/', async (req, res) => {
	try {
		ok(res, await disciplinesService.getBySpecialty(req.params.id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
disciplinesRouter.put('/', async (req, res) => {
	try {
		await disciplinesService.replaceForSpecialty(req.params.id, req.body);
		ok(res, await disciplinesService.getBySpecialty(req.params.id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
disciplinesRouter.post('/', async (req, res) => {
	try {
		ok(
			res,
			await disciplinesService.create({
				...req.body,
				specialty_id: req.params.id,
			}),
			201,
		);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
disciplinesRouter.patch('/:disciplineId', async (req, res) => {
	try {
		const data = await disciplinesService.update(
			req.params.disciplineId,
			req.body,
		);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
disciplinesRouter.delete('/:disciplineId', async (req, res) => {
	try {
		const removed = await disciplinesService.remove(req.params.disciplineId);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.disciplineId });
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/specialties/:id/career-roles
// ─────────────────────────────────────────────────────────────────────────────

const careerRolesRouter = express.Router({ mergeParams: true });

careerRolesRouter.get('/', async (req, res) => {
	try {
		ok(res, await careerRolesService.getBySpecialty(req.params.id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
careerRolesRouter.put('/', async (req, res) => {
	try {
		await careerRolesService.replaceForSpecialty(req.params.id, req.body);
		ok(res, await careerRolesService.getBySpecialty(req.params.id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
careerRolesRouter.post('/', async (req, res) => {
	try {
		ok(
			res,
			await careerRolesService.create({
				...req.body,
				specialty_id: req.params.id,
			}),
			201,
		);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
careerRolesRouter.patch('/:roleId', async (req, res) => {
	try {
		const data = await careerRolesService.update(req.params.roleId, req.body);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
careerRolesRouter.delete('/:roleId', async (req, res) => {
	try {
		const removed = await careerRolesService.remove(req.params.roleId);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.roleId });
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/specialties/:id/erasmus
// ─────────────────────────────────────────────────────────────────────────────

const erasmusRouter = express.Router({ mergeParams: true });

erasmusRouter.get('/', async (req, res) => {
	try {
		ok(res, await erasmusService.getBySpecialty(req.params.id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
erasmusRouter.put('/', async (req, res) => {
	try {
		ok(res, await erasmusService.upsert(req.params.id, req.body));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
erasmusRouter.delete('/', async (req, res) => {
	try {
		await erasmusService.remove(req.params.id);
		ok(res, null);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/study-forms
// ─────────────────────────────────────────────────────────────────────────────

const studyFormsRouter = express.Router();
studyFormsRouter.get('/', async (req, res) => {
	try {
		ok(res, await studyFormsService.getAll());
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/companies
// ─────────────────────────────────────────────────────────────────────────────

const companiesRouter = express.Router();

companiesRouter.get('/', async (req, res) => {
	try {
		ok(res, await companiesService.getAll(req.query.institute_id));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
companiesRouter.get('/:id', async (req, res) => {
	try {
		const data = await companiesService.getById(req.params.id);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
companiesRouter.post('/', async (req, res) => {
	try {
		ok(res, await companiesService.create(req.body), 201);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
companiesRouter.patch('/:id', async (req, res) => {
	try {
		const data = await companiesService.update(req.params.id, req.body);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
companiesRouter.delete('/:id', async (req, res) => {
	try {
		const removed = await companiesService.remove(req.params.id);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.id });
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// ROUTES — /api/institutes/:id/media
// ─────────────────────────────────────────────────────────────────────────────

const mediaRouter = express.Router({ mergeParams: true });

mediaRouter.get('/', async (req, res) => {
	try {
		ok(res, await mediaService.getByInstitute(req.params.id, req.query.type));
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
mediaRouter.post('/', async (req, res) => {
	try {
		ok(
			res,
			await mediaService.create({ ...req.body, institute_id: req.params.id }),
			201,
		);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
mediaRouter.patch('/:mediaId', async (req, res) => {
	try {
		const data = await mediaService.update(req.params.mediaId, req.body);
		if (!data) return notFound(res);
		ok(res, data);
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});
mediaRouter.delete('/:mediaId', async (req, res) => {
	try {
		const removed = await mediaService.remove(req.params.mediaId);
		if (!removed) return notFound(res);
		ok(res, { id: req.params.mediaId });
	} catch (e) {
		console.error(e);
		err(res, e.message);
	}
});

// ─────────────────────────────────────────────────────────────────────────────
// MOUNT ROUTERS
// ─────────────────────────────────────────────────────────────────────────────

app.use('/api/auth', authRouter);
app.use('/api/institutes', institutesRouter);
app.use('/api/institutes/:id/media', mediaRouter);
app.use('/api/knowledge-fields', knowledgeRouter);
app.use('/api/specialties', specialtiesRouter);
app.use('/api/specialties/:id/disciplines', requireAuth, disciplinesRouter);
app.use('/api/specialties/:id/career-roles', requireAuth, careerRolesRouter);
app.use('/api/specialties/:id/erasmus', requireAuth, erasmusRouter);
app.use('/api/study-forms', requireAuth, studyFormsRouter);
app.use('/api/companies', companiesRouter);

// ─────────────────────────────────────────────────────────────────────────────
// ADMIN API ROUTES — /api/admin
// Plain array responses (no { success, data } wrapper) — matches Angular service
// ─────────────────────────────────────────────────────────────────────────────

const adminRouter = express.Router();

adminRouter.use(requireAuth);

adminRouter.get('/institutes', async (req, res) => {
	try {
		res.json(await institutesService.getAll());
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.post('/institutes', async (req, res) => {
	try {
		res.status(201).json(await institutesService.create(req.body));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.put('/institutes/:id', async (req, res) => {
	try {
		const data = await institutesService.update(req.params.id, req.body);
		if (!data) return res.status(404).json({ message: 'Not found' });
		res.json(data);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.delete('/institutes/:id', async (req, res) => {
	try {
		const removed = await institutesService.remove(req.params.id);
		if (!removed) return res.status(404).json({ message: 'Not found' });
		res.json({ id: req.params.id });
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.get('/knowledge-fields', async (req, res) => {
	try {
		res.json(await knowledgeFieldsService.getAll(req.query.institute_id));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.post('/knowledge-fields', async (req, res) => {
	try {
		res.status(201).json(await knowledgeFieldsService.create(req.body));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.put('/knowledge-fields/:id', async (req, res) => {
	try {
		const data = await knowledgeFieldsService.update(req.params.id, req.body);
		if (!data) return res.status(404).json({ message: 'Not found' });
		res.json(data);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.delete('/knowledge-fields/:id', async (req, res) => {
	try {
		const removed = await knowledgeFieldsService.remove(req.params.id);
		if (!removed) return res.status(404).json({ message: 'Not found' });
		res.json({ id: req.params.id });
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.get('/specialties', async (req, res) => {
	try {
		res.json(
			await specialtiesService.getAll({
				knowledge_field_id: req.query.knowledge_field_id,
				degree: req.query.degree,
				search: req.query.search,
			}),
		);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.get('/companies', async (req, res) => {
	try {
		res.json(await companiesService.getAll(req.query.institute_id));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.post('/companies', async (req, res) => {
	try {
		res.status(201).json(await companiesService.create(req.body));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.put('/companies/:id', async (req, res) => {
	try {
		const data = await companiesService.update(req.params.id, req.body);
		if (!data) return res.status(404).json({ message: 'Not found' });
		res.json(data);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.delete('/companies/:id', async (req, res) => {
	try {
		const removed = await companiesService.remove(req.params.id);
		if (!removed) return res.status(404).json({ message: 'Not found' });
		res.json({ id: req.params.id });
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.get('/media', async (req, res) => {
	try {
		res.json(
			await mediaService.getByInstitute(req.query.institute_id, req.query.type),
		);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.post('/media', async (req, res) => {
	try {
		res.status(201).json(await mediaService.create(req.body));
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.put('/media/:id', async (req, res) => {
	try {
		const data = await mediaService.update(req.params.id, req.body);
		if (!data) return res.status(404).json({ message: 'Not found' });
		res.json(data);
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

adminRouter.delete('/media/:id', async (req, res) => {
	try {
		const removed = await mediaService.remove(req.params.id);
		if (!removed) return res.status(404).json({ message: 'Not found' });
		res.json({ id: req.params.id });
	} catch (e) {
		console.error(e);
		res.status(500).json({ message: e.message });
	}
});

app.use('/api/admin', adminRouter);

// ─────────────────────────────────────────────────────────────────────────────
// HEALTHCHECK
// ─────────────────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
	res.json({ status: 'ok', version: '1.0.0' });
});

// ─────────────────────────────────────────────────────────────────────────────
// 404 + GLOBAL ERROR HANDLER
// ─────────────────────────────────────────────────────────────────────────────

app.use((req, res) => {
	res.status(404).json({
		success: false,
		message: `Route ${req.method} ${req.path} not found`,
	});
});

app.use((error, req, res, _next) => {
	console.error('Unhandled error:', error);
	res.status(500).json({ success: false, message: error.message });
});

export default app;
