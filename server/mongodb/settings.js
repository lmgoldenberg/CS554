export const mongoConfig = {
  //the live site sets MONGO_URL to the Atlas cluster, everything else uses local MongoDB
  serverUrl: process.env.MONGO_URL || 'mongodb://localhost:27017/',
   //.env.test sets MONGO_DATABASE, so login tests use their own database and never touch final_project
  database: process.env.MONGO_DATABASE ?? 'final_project'
};
