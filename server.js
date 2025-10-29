const express = require('express');
const app = express();
const port = 3000;
const path = require('path');
const multer = require('multer');
const userModel = require('./models/userModel');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const fs = require('fs'); // Módulo nativo para manipulação de pastas


const createUploadDirectory = (dir) => { // Função para criar o diretório de upload, se ele não existir.
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
        console.log(`Diretório ${dir} criado automaticamente.`);
    }
};

const fileFilter = (req, file, cb) => { // Função para validar o tipo de arquivo (fileFilter).
    // Permite apenas JPG ou PNG.
    if (file.mimetype === 'image/jpeg' || file.mimetype === 'image/png') {
        cb(null, true); 
    } else {
        cb(new Error('Tipo de arquivo inválido. Apenas JPG e PNG são permitidos.'), false);
    }
};

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5MB em bytes

app.use(express.json());


app.get('/', (req,res) => {
    res.sendFile(path.join(__dirname,'frontend_atividade_incompleto.html'));
});

app.get('/register', (req, res) => {
  res.sendFile(path.join(__dirname, 'frontend_cadastro.html'));
});

app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'login.html'));
});


app.listen(port, ()=> {
    console.log(`Servidor esta rodando na porta: ${port}`);
});

const storage = multer.diskStorage({
    destination: function(req,file,cd){
        const uploadDiretorio = 'uploads/';
        createUploadDirectory(uploadDiretorio); // <--- Chamada para verificar/criar pasta
        cd(null, uploadDiretorio); // <--- Usa a constante local 'uploadDir'
    },
    filename: function(req,file,cd){
        cd(null, Date.now() + path.extname(file.originalname));
    }
});

const upload = multer({
    storage: storage,
    fileFilter: fileFilter, // <--- Aplica o filtro de tipo
    limits: {              // <--- Aplica os limites de tamanho e quantidade
        fileSize: MAX_FILE_SIZE, 
        files: 10
    }
});

app.post('/upload', verificarToken, (req, res) => {upload.array('meusArquivos', 10)(req, res, function (err) { // Chama 'upload.single' (Middleware) e passa uma função de callback (err)
        
        if (err instanceof multer.MulterError) { // Verifica se o erro é uma instância de erro do Multer (limits)
            return res.status(400).send({ 
                message: `Erro do Multer: ${err.code}.`,
                detail: "Verifique o tamanho ou a quantidade de arquivos."
            });
        } 
        
        if (err) { // Captura o erro customizado do fileFilter ou outros erros genéricos.
            return res.status(400).send({ message: err.message });
        }

        
        if (!req.files || req.files.length === 0) {// Lógica de Sucesso
            return res.status(400).send('Nenhum arquivo enviado');
        }

        const nomesArquivos = req.files.map(f => f.filename);
     res.status(200).json({ 
        mensagem: 'Arquivos enviados com sucesso!', 
        arquivos: nomesArquivos 
    });
    });
});

app.post('/register', async (req, res) => {
    const { username, email, password } = req.body;

    if (userModel.findByUsername(username)) {
        return res.status(400).json({ message: 'Usuario ja existe' });
    }
    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);

    const newUser = userModel.Adduser({ username, email, passwordHash });

    res.status(201).json({ message: 'Usuario cadastrado com sucesso', user: {
        id: newUser.id, username: newUser.username}
    
    });
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = userModel.findByUsername(username);
    if (!user) {
        return res.status(401).json({ message: 'Credenciais invalidas' });
    }
    const passwordMatch = await bcrypt.compare(password, user.passwordHash);
    if (!passwordMatch) {
        return res.status(401).json({ message: 'Credenciais invalidas' });
    }
    const payload = { userId: user.id, username: user.username };
const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' });
res.json({ message: 'Login realizado com sucesso', token });


});

function verificarToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
        return res.status(401).json({ message: 'Token nao fornecido' });
    }
    const token = authHeader.split(' ')[1];
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {       
        if (err) {
            return res.status(403).json({ message: 'Token invalido ou expirado' });
        }
         req.userId = decoded.userId;
    next();
    })
   
};

