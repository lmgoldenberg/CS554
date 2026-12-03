//YOU WILL NEED TO CHANGE THE DB NAME TO MATCH THE REQUIRED DB NAME IN THE ASSIGNMENT SPECS!!!
export const mongoConfig = {
  serverUrl: 'mongodb://localhost:27017/',
  //npm test loads .env.test (NODE_ENV=test), so tests use their own database and never touch final_project
  database: process.env.NODE_ENV === 'test' ? 'final_project_test' : 'final_project'
};
