document.addEventListener('DOMContentLoaded',()=>{
  document.querySelectorAll('input[type=date]').forEach(i=>{if(!i.value){i.value=new Date().toISOString().slice(0,10)}});
  setTimeout(()=>document.querySelectorAll('.flash').forEach(f=>f.style.display='none'),4500);
});
