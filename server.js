const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs').promises; // Usamos .promises para no bloquear el Event Loop
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'mi_secreto_super_seguro'; // En producción, usa variables de entorno (.env)

// Archivos de persistencia
const TAREAS_FILE = path.join(__dirname, 'tareas.json');
const USUARIOS_FILE = path.join(__dirname, 'usuarios.json');

// --- MIDDLEWARES GLOBALES ---
app.use(bodyParser.json());

// --- FUNCIONES AUXILIARES (Manejo de fs) ---

// Función genérica para leer archivos JSON
const leerArchivo = async (ruta) => {
    try {
        const data = await fs.readFile(ruta, 'utf-8');
        return JSON.parse(data);
    } catch (error) {
        // Si el archivo no existe, retornamos un array vacío
        if (error.code === 'ENOENT') {
            await fs.writeFile(ruta, JSON.stringify([], null, 2));
            return [];
        }
        throw error;
    }
};

// Función genérica para escribir en archivos JSON
const escribirArchivo = async (ruta, contenido) => {
    await fs.writeFile(ruta, JSON.stringify(contenido, null, 2));
};

// --- MIDDLEWARE DE AUTENTICACIÓN ---
const autenticarToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    // El formato esperado es "Bearer <token>"
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: 'Acceso denegado. Token no proporcionado.' });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: 'Token inválido o expirado.' });
        req.user = user;
        next(); // Si todo está bien, pasa al siguiente controlador
    });
};

// --- RUTAS DE AUTENTICACIÓN ---

// POST /register
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) throw new Error('Faltan datos de usuario');

        const usuarios = await leerArchivo(USUARIOS_FILE);
        
        // Verificar si usuario ya existe
        if (usuarios.find(u => u.username === username)) {
            return res.status(400).json({ error: 'El usuario ya existe' });
        }

        // Encriptar contraseña (async)
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const nuevoUsuario = { username, password: hashedPassword };
        usuarios.push(nuevoUsuario);
        await escribirArchivo(USUARIOS_FILE, usuarios);

        res.status(201).json({ message: 'Usuario registrado exitosamente' });
    } catch (error) {
        next(error);
    }
});

// POST /login
app.post('/login', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerArchivo(USUARIOS_FILE);
        const usuario = usuarios.find(u => u.username === username);

        if (!usuario) return res.status(400).json({ error: 'Usuario no encontrado' });

        // Comparar contraseñas
        const validPassword = await bcrypt.compare(password, usuario.password);
        if (!validPassword) return res.status(400).json({ error: 'Contraseña incorrecta' });

        // Generar Token
        const token = jwt.sign({ username: usuario.username }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ token });
    } catch (error) {
        next(error);
    }
});

// --- RUTAS DE TAREAS (CRUD) - Protegidas ---

// GET /tareas
app.get('/tareas', autenticarToken, async (req, res, next) => {
    try {
        const tareas = await leerArchivo(TAREAS_FILE);
        res.json(tareas);
    } catch (error) {
        next(error);
    }
});

// POST /tareas
app.post('/tareas', autenticarToken, async (req, res, next) => {
    try {
        const { titulo, descripcion } = req.body;
        
        // Validación básica de datos
        if (!titulo || !descripcion) {
            return res.status(400).json({ error: 'El título y la descripción son obligatorios' });
        }

        const tareas = await leerArchivo(TAREAS_FILE);
        
        const nuevaTarea = {
            id: Date.now().toString(), // Generación simple de ID único
            titulo,
            descripcion,
            creadoPor: req.user.username // Guardamos quién creó la tarea
        };

        tareas.push(nuevaTarea);
        await escribirArchivo(TAREAS_FILE, tareas);

        res.status(201).json(nuevaTarea);
    } catch (error) {
        next(error);
    }
});

// PUT /tareas/:id
app.put('/tareas/:id', autenticarToken, async (req, res, next) => {
    try {
        const { id } = req.params;
        const { titulo, descripcion } = req.body;
        
        let tareas = await leerArchivo(TAREAS_FILE);
        const indice = tareas.findIndex(t => t.id === id);

        if (indice === -1) return res.status(404).json({ error: 'Tarea no encontrada' });

        // Actualizamos solo los campos enviados
        tareas[indice] = {
            ...tareas[indice],
            titulo: titulo || tareas[indice].titulo,
            descripcion: descripcion || tareas[indice].descripcion
        };

        await escribirArchivo(TAREAS_FILE, tareas);
        res.json(tareas[indice]);
    } catch (error) {
        next(error);
    }
});

// DELETE /tareas/:id
app.delete('/tareas/:id', autenticarToken, async (req, res, next) => {
    try {
        const { id } = req.params;
        let tareas = await leerArchivo(TAREAS_FILE);
        
        const nuevaLista = tareas.filter(t => t.id !== id);

        if (tareas.length === nuevaLista.length) {
            return res.status(404).json({ error: 'Tarea no encontrada para eliminar' });
        }

        await escribirArchivo(TAREAS_FILE, nuevaLista);
        res.status(200).json({ message: 'Tarea eliminada correctamente' });
    } catch (error) {
        next(error);
    }
});

// --- MIDDLEWARE DE MANEJO DE ERRORES ---
// Este middleware siempre va al final de las definiciones de rutas
app.use((err, req, res, next) => {
    console.error(err.stack); // Debugging en consola
    res.status(500).json({ 
        error: 'Ocurrió un error interno en el servidor',
        detalle: err.message 
    });
});

// --- INICIAR SERVIDOR ---
app.listen(PORT, () => {
    console.log(`Servidor corriendo en http://localhost:${PORT}`);
    console.log('Modo de depuración disponible con --inspect');
});