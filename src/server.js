import app from './app.js';

const port = process.env.PORT || 5001;

app.listen(port, '0.0.0.0', () => {
	console.log(`Server app listening on port ${port}`);
});

process.on('unhandledRejection', (reason) => {
	console.error('Unhandled rejection:', reason);
});

process.on('uncaughtException', (err) => {
	console.error('Uncaught exception:', err);
});
