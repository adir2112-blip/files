update storage.buckets
   set allowed_mime_types = array['image/*', 'application/pdf', 'video/mp4', 'video/quicktime'],
       file_size_limit = 10485760
 where id = 'attachments';
