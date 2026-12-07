//YOU WILL NEED TO CHANGE THE DB NAME TO MATCH THE REQUIRED DB NAME IN THE ASSIGNMENT SPECS!!!
export const mongoConfig = {
  serverUrl: 'mongodb://localhost:27017/',
   //.env.test sets MONGO_DATABASE, so login tests use their own database and never touch final_project
  database: process.env.MONGO_DATABASE ?? 'final_project'
};
