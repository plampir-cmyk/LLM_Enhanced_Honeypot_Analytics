cd /var/www/meridian-portal
git pull origin main
sudo systemctl restart nginx
tail -f /var/log/nginx/error.log
psql -h 10.20.4.41 -U portal_ro -d meridian
docker ps
docker logs meridian-portal-app
vim deploy/release.env
./deploy/rollout.sh staging
cat ~/notes/handover.md
ssh svc-deploy@10.20.4.41
exit
htop
df -h
sudo tail -n 50 /var/log/auth.log
crontab -l
cat /etc/nginx/sites-available/meridian-portal
