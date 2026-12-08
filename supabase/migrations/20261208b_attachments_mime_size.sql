-- Security round 3 (8.12.2026): קבצים מצורפים — בלי SVG (image/* כלל גם image/svg+xml, שמוגש
-- מהדומיין של Supabase ויכול להריץ סקריפט). הדף ממילא ממיר כל תמונה ל-JPEG לפני העלאה,
-- כך שאין שינוי למשתמשים. גבול גודל 10MB — זהה למה שמוגדר היום ב-bucket (נכתב כאן כדי
-- שהריפו יהיה מקור האמת).
update storage.buckets
   set allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp', 'image/gif',
                                  'image/heic', 'image/heif',
                                  'application/pdf', 'video/mp4', 'video/quicktime'],
       file_size_limit = 10485760
 where id = 'attachments';
