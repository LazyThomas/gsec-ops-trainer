(function(){if(ED.length!==QB.length)throw new Error('ED/QB length mismatch '+ED.length+' vs '+QB.length);
QB.forEach((q,i)=>{if(!q.q.startsWith(ED[i][0]))throw new Error('Explanation order mismatch at '+i+': '+ED[i][0]+' | '+q.q);q.x=ED[i][1]})})();
